//! Сборка загрузочного диска nomad: GPT + ESP (FAT16) c
//! /efi/boot/bootx64.efi и /nomad/{kernel.elf,init.elf[,boot.pak]}.
//!
//! Самодостаточно: без mtools/mount (их нет без root на машине).
//! Формат FAT16 — OVMF читает 8.3-имена без LFN; кластеров 65247 >= 4085,
//! детект FAT16 корректен.
//!
//! Usage: mkimage <out.img> <bootx64.efi> <kernel.elf> [<init.elf> [<boot.pak>]]

const std = @import("std");

const SECTOR: usize = 512;
const PART_START_LBA: u64 = 34; // после GPT-записей (LBA 2..33)
const BACKUP_ENTRIES_SECTORS: u64 = 32;

// FAT16-геометрия (в секторах относительно начала раздела).
const FAT_SECTORS: u32 = 256; // 65536 записей * 2Б / 512: хватает при любом числе кластеров
const ROOT_SECTORS: u32 = 32; // 512 записей
const DATA_START: u32 = 1 + FAT_SECTORS + ROOT_SECTORS; // 289
const RESERVED: u32 = 1;
const CLUSTERS_MAX: u64 = 65524; // больше — уже не FAT16
const DIRECTORIES: u64 = 3;

/// Размер раздела под его файлы. Обычный образ — 65000 секторов
/// (~31.7 МиБ) по сектору на кластер; когда в boot pack лежит корневой
/// том, кластер удваивается, пока файлы не войдут.
const Geometry = struct {
    part_sectors: u64 = 65000,
    cluster: u32 = 1, // секторов

    fn of(sizes: []const usize) !Geometry {
        var g = Geometry{};
        while (g.cluster <= 64) : (g.cluster *= 2) {
            var need: u64 = DIRECTORIES;
            for (sizes) |size| need += std.math.divCeil(u64, size, g.cluster * SECTOR) catch unreachable;
            if (g.cluster > 1) g.part_sectors = std.mem.alignForward(u64, DATA_START + (need + 2) * g.cluster, 2048);
            // Последний кластер образа не занимаем, как и раньше.
            if (need + 1 < g.clusters() and g.clusters() <= CLUSTERS_MAX) return g;
        }
        return error.NoSpaceLeft;
    }

    fn clusters(g: Geometry) u64 {
        return (g.part_sectors - DATA_START) / g.cluster;
    }

    fn diskSectors(g: Geometry) u64 {
        return PART_START_LBA + g.part_sectors + BACKUP_ENTRIES_SECTORS + 1;
    }

    /// Смещение кластера в разделе: зона данных начинается с DATA_START.
    fn clusterOff(g: Geometry, cluster: u16) usize {
        return (DATA_START + @as(usize, cluster - 2) * g.cluster) * SECTOR;
    }
};

// GUID'ы (GPT, mixed-endian).
const ESP_TYPE_GUID = [_]u8{ 0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B };
const PART_GUID = [_]u8{ 0x4E, 0x4F, 0x4D, 0x41, 0x44, 0x00, 0x11, 0xD2, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B }; // "NOMA"...
const DISK_GUID = [_]u8{ 0x6E, 0x6F, 0x6D, 0x61, 0x64, 0x2D, 0x65, 0x73, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };

const ClusterState = struct {
    next: u16 = 2, // 0/1 — зарезервированы
};

fn put(comptime T: type, buf: []u8, off: usize, v: T) void {
    std.mem.writeInt(T, buf[off..][0..@divExact(@typeInfo(T).int.bits, 8)], v, .little);
}

/// Выделить n кластеров (последовательные), записать данные, проставить
/// FAT-цепочку. Возвращает первый кластер.
fn addFileData(g: Geometry, part: []u8, fat: []u16, st: *ClusterState, data: []const u8) !u16 {
    if (data.len == 0) return 0;
    const n = std.math.divCeil(u64, data.len, g.cluster * SECTOR) catch unreachable;
    if (st.next + n - 1 >= g.clusters()) return error.NoSpaceLeft;
    const first = st.next;
    st.next += @intCast(n);
    // Кластеры идут подряд, значит и данные ложатся одним куском.
    @memcpy(part[g.clusterOff(first)..][0..data.len], data);
    for (first..st.next) |c| fat[c] = if (c + 1 < st.next) @intCast(c + 1) else 0xFFFF;
    return first;
}

/// Кластер-каталог: одна запись (16 записей на сектор).
fn addDirCluster(fat: []u16, st: *ClusterState) !u16 {
    const first = st.next;
    fat[first] = 0xFFFF;
    st.next += 1;
    return first;
}

fn dirEntry(out: []u8, off: usize, nm83: *const [11]u8, attr: u8, cluster: u16, size: u32) void {
    @memcpy(out[off..][0..11], nm83);
    out[off + 11] = attr;
    @memset(out[off + 12 .. off + 26], 0);
    put(u16, out, off + 26, cluster);
    put(u32, out, off + 28, size);
}

/// Обязательные «.» и «..» в начале подкаталога (родитель-корень — 0).
/// Без них Linux считает каталог битым, а драйвер прошивки вправе не
/// найти в нём файлы.
fn dotEntries(g: Geometry, part: []u8, dir: u16, parent: u16) void {
    dirEntry(part, g.clusterOff(dir), ".          ", 0x10, dir, 0);
    dirEntry(part, g.clusterOff(dir) + 32, "..         ", 0x10, parent, 0);
}

fn name83(buf: *[11]u8, base: *const [8]u8, ext: *const [3]u8) void {
    @memcpy(buf[0..8], base);
    @memcpy(buf[8..11], ext);
}

/// Собрать раздел FAT16 в part (part_sectors*512).
fn buildPartition(g: Geometry, part: []u8, efi: []const u8, kernel: []const u8, init: []const u8, pack: ?[]const u8) !void {
    @memset(part, 0);

    // --- boot sector + BPB ---
    part[0] = 0xEB;
    part[1] = 0x3C;
    part[2] = 0x90;
    @memcpy(part[3..11], "NOMADIMG");
    put(u16, part, 11, 512); // bytes/sector
    part[13] = @intCast(g.cluster); // sectors/cluster
    put(u16, part, 14, RESERVED);
    part[16] = 1; // nfats
    put(u16, part, 17, @intCast(ROOT_SECTORS * 16)); // root entries
    put(u16, part, 19, 0); // total16
    part[21] = 0xF8; // media
    put(u16, part, 22, FAT_SECTORS); // fatsz16 — БЕЗ этого OVMF не видит ФС
    put(u16, part, 24, 63); // spt
    put(u16, part, 26, 255); // heads
    put(u32, part, 28, 0); // hidden
    put(u32, part, 32, @intCast(g.part_sectors)); // total32
    put(u32, part, 36, 0); // reserved? — FAT16: drive num @36
    part[36] = 0x80; // drive
    part[37] = 0; // reserved
    part[38] = 0x29; // boot sig
    put(u32, part, 39, 0x4E4F_4D41); // volume id
    @memcpy(part[43..54], "NOMAD ESP  ");
    @memcpy(part[54..62], "FAT16   ");
    put(u16, part, 510, 0xAA55);

    // --- FAT ---
    const fat_off = RESERVED * SECTOR;
    const fat: []u16 = @as([*]u16, @ptrCast(@alignCast(part.ptr + fat_off)))[0 .. FAT_SECTORS * SECTOR / 2];
    fat[0] = 0xFFF8;
    fat[1] = 0xFFFF;

    var st = ClusterState{};

    // --- каталоги ---
    const efi_dir = try addDirCluster(fat, &st);
    const boot_dir = try addDirCluster(fat, &st);
    const nomad_dir = try addDirCluster(fat, &st);

    // --- файлы ---
    const bootx64 = try addFileData(g, part, fat, &st, efi);
    const kernel_cl = try addFileData(g, part, fat, &st, kernel);
    const initf_cl = try addFileData(g, part, fat, &st, init);
    const pack_cl: u16 = if (pack) |p| try addFileData(g, part, fat, &st, p) else 0;

    // --- корневой каталог ---
    const root_off = (RESERVED + FAT_SECTORS) * SECTOR;
    var nm: [11]u8 = undefined;
    name83(&nm, "EFI     ", "   ");
    dirEntry(part, root_off, &nm, 0x10, efi_dir, 0);
    name83(&nm, "NOMAD   ", "   ");
    dirEntry(part, root_off + 32, &nm, 0x10, nomad_dir, 0);

    // Метка тома — та же, что в загрузочном секторе.
    dirEntry(part, root_off + 64, "NOMAD ESP  ", 0x08, 0, 0);

    dotEntries(g, part, efi_dir, 0);
    dotEntries(g, part, boot_dir, efi_dir);
    dotEntries(g, part, nomad_dir, 0);

    // /efi: BOOT; /efi/boot: BOOTX64 EFI
    name83(&nm, "BOOT    ", "   ");
    dirEntry(part, g.clusterOff(efi_dir) + 64, &nm, 0x10, boot_dir, 0);
    name83(&nm, "BOOTX64 ", "EFI");
    dirEntry(part, g.clusterOff(boot_dir) + 64, &nm, 0x20, bootx64, @intCast(efi.len));

    // /nomad: KERNEL ELF, INIT ELF
    name83(&nm, "KERNEL  ", "ELF");
    dirEntry(part, g.clusterOff(nomad_dir) + 64, &nm, 0x20, kernel_cl, @intCast(kernel.len));
    name83(&nm, "INIT    ", "ELF");
    dirEntry(part, g.clusterOff(nomad_dir) + 96, &nm, 0x20, initf_cl, @intCast(init.len));
    if (pack) |p| {
        // Boot pack (core/bootpak.zig): все серверы init'а одним файлом.
        name83(&nm, "BOOT    ", "PAK");
        dirEntry(part, g.clusterOff(nomad_dir) + 128, &nm, 0x20, pack_cl, @intCast(p.len));
    }

    // FAT-записи каталогов проставлены (addDirCluster).
}

/// Синтетический init для смоука п.3 + DMA (п. IOMMU):
///   1) сисколл 9999 — неизвестный номер -> код ошибки в rax (путь
///      Returned: dispatch -> sysret -> юзер продолжил);
///   2) DEVICE_REGISTER(48, ecam_ref, REF, BDF 00:01.0) — саморегистрация
///      тестового pci-serial стенда. Кап ECAM-спана ищется сканом REF-капов
///      FrameRange по бейджу вида ECAM(4): kernel добавляет ECAM-запись
///      последней, её owned-индекс зависит от стенда, а бейдж стабилен.
///      Предрегистрация DeviceKObj на boot убрана (Полигон 2026-12-05) —
///      seed-хендла устройства больше нет, регистрируем сами;
///   3) DMA_ATTACH(49, device_handle) — ленивый домен IOMMU;
///   4) DMA_MAP(50, device, frame=(3<<48)|0, rights=R|W) -> map_handle
///      (первый seed-кап FrameRange; путь в домен: SS-таблицы + QI);
///   5) DMA_ADDRESS(51, map_handle) -> iova; DMA_UNMAP(52) — разрыв +
///      IOVA в арену;
///   6) SLEEP_HANDLE_CREATE(16) -> хендл;
///   7) SLEEP_WAIT(17, handle, OWNED, usize::MAX) — парковка
///      (путь Blocked: диспетчер -> idle). Настоящий init заменит.
/// IOMMU обязателен: любой отказ DMA-секции, включая ненайденный
/// ECAM, — ud2-трап (видимый #UD-маркер отказа).
/// Минимальный ELF64 ET_EXEC: один PT_LOAD R|X @ 0x400000 (страница),
/// entry = 0x400000 + 0x78 (начало кода). Номера — abi.rs.
pub fn syntheticInit(buf: []u8) []const u8 {
    std.debug.assert(buf.len >= 0x1000);
    @memset(buf[0..0x1000], 0);

    // ehdr
    @memcpy(buf[0..4], "\x7fELF");
    buf[4] = 2; // 64-bit
    buf[5] = 1; // LE
    buf[6] = 1; // version
    put(u16, buf, 16, 2); // e_type EXEC
    put(u16, buf, 18, 0x3E); // e_machine x86-64
    put(u32, buf, 20, 1); // e_version
    put(u64, buf, 24, 0x40_0000 + 0x78); // e_entry
    put(u64, buf, 32, 0x40); // e_phoff
    put(u16, buf, 52, 64); // e_ehsize
    put(u16, buf, 54, 56); // e_phentsize
    put(u16, buf, 56, 1); // e_phnum

    // phdr: PT_LOAD R|X, [0x400000, +0x1000)
    put(u32, buf, 0x40, 1); // p_type PT_LOAD
    put(u32, buf, 0x44, 5); // p_flags R|X
    put(u64, buf, 0x48, 0); // p_offset
    put(u64, buf, 0x50, 0x40_0000); // p_vaddr
    put(u64, buf, 0x58, 0x40_0000); // p_paddr
    put(u64, buf, 0x60, 0x1000); // p_filesz
    put(u64, buf, 0x68, 0x1000); // p_memsz
    put(u64, buf, 0x70, 0x1000); // p_align

    const code = [_]u8{
    // Секции: unknown-syscall → DMA (исходник — synth_init_dma.S рядом) →
    // таймаут-сны ×2 (~2с — AP успевают выйти в онлайн) → IPC шаг 15
    // (канал/try-круг/бейдж/WOULD_BLOCK/CLOSED) → TLB-маркер
    // (MEM_MAP+MEM_UNMAP — broadcast+барьер shootdown) → фолт-kill →
    // парковка-страховка. Любой отказ — ud2 (user fault v=6 в логе);
    // успех — v=14 на записи по нулевому адресу. Перед IPC_TRY_SEND
    // r10 обнуляется: это cap_h, 0 — слово без капа.

        0x48, 0xC7, 0xC0, 0x0F, 0x27, 0x00, 0x00, 0x0F, 0x05, 0x49, 0xBE, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x41, 0xBF, 0x80, 0x00, 0x00,
        0x00, 0x4C, 0x89, 0xF7, 0xBE, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x54,
        0x24, 0xC0, 0x41, 0xBA, 0x20, 0x00, 0x00, 0x00, 0xB8, 0x2F, 0x00, 0x00,
        0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x78, 0x08, 0x48, 0x83, 0x7C, 0x24,
        0xD0, 0x04, 0x74, 0x0A, 0x49, 0xFF, 0xC6, 0x41, 0xFF, 0xCF, 0x75, 0xD1,
        0xEB, 0x78, 0x4C, 0x89, 0xF7, 0xBE, 0x01, 0x00, 0x00, 0x00, 0xBA, 0x08,
        0x00, 0x00, 0x00, 0xB8, 0x30, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85,
        0xC0, 0x78, 0x5F, 0x49, 0x89, 0xC6, 0x4C, 0x89, 0xF7, 0x31, 0xF6, 0x31,
        0xD2, 0xB8, 0x31, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x75,
        0x49, 0x4C, 0x89, 0xF7, 0x31, 0xF6, 0x48, 0xBA, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x00, 0x45, 0x31, 0xD2, 0x41, 0xB8, 0x03, 0x00, 0x00,
        0x00, 0xB8, 0x32, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x78,
        0x25, 0x49, 0x89, 0xC4, 0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xB8, 0x33, 0x00,
        0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x78, 0x11, 0x4C, 0x89, 0xE7,
        0x31, 0xF6, 0xB8, 0x34, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0,
        0x74, 0x02, 0x0F, 0x0B, 0x48, 0xC7, 0xC0, 0x10, 0x00, 0x00, 0x00, 0x31,
        0xFF, 0x0F, 0x05, 0x49, 0x89, 0xC5, 0x48, 0x85, 0xC0, 0x79, 0x02, 0x0F,
        0x0B, 0x4C, 0x89, 0xEF, 0x31, 0xF6, 0x48, 0xC7, 0xC2, 0x05, 0x00, 0x00,
        0x00, 0x48, 0xC7, 0xC0, 0x12, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85,
        0xC0, 0x74, 0x02, 0x0F, 0x0B, 0x4C, 0x89, 0xEF, 0x31, 0xF6, 0x48, 0xC7,
        0xC2, 0xFF, 0xFF, 0xFF, 0xFF, 0x48, 0xC7, 0xC0, 0x11, 0x00, 0x00, 0x00,
        0x0F, 0x05, 0x48, 0x3D, 0x05, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0F, 0x0B,
        0x48, 0xC7, 0xC0, 0x16, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC7, 0x04, 0x00,
        0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0xC7, 0x48, 0x85, 0xC0, 0x79, 0x02,
        0x0F, 0x0B, 0x4C, 0x89, 0xFF, 0x31, 0xF6, 0x48, 0xC7, 0xC2, 0x34, 0x12,
        0x00, 0x00, 0x6A, 0x19, 0x58, 0x45, 0x31, 0xD2, 0x90, 0x0F, 0x05, 0x48,
        0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B, 0x4C, 0x89, 0xFF, 0x31, 0xF6, 0x48,
        0xC7, 0xC2, 0x02, 0x00, 0x00, 0x00, 0x41, 0xBA, 0x5A, 0x00, 0x00, 0x00,
        0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0xC4,
        0x48, 0x85, 0xC0, 0x79, 0x02, 0x0F, 0x0B, 0x4C, 0x89, 0xE7, 0xBE, 0x01,
        0x00, 0x00, 0x00, 0x48, 0xC7, 0xC2, 0x78, 0x56, 0x00, 0x00, 0x6A, 0x19,
        0x58, 0x45, 0x31, 0xD2, 0x90, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x74, 0x02,
        0x0F, 0x0B, 0x4C, 0x89, 0xFF, 0x31, 0xF6, 0x31, 0xD2, 0x48, 0xC7, 0xC0,
        0x1A, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x3D, 0x34, 0x12, 0x00, 0x00,
        0x74, 0x02, 0x0F, 0x0B, 0x48, 0x85, 0xD2, 0x74, 0x02, 0x0F, 0x0B, 0x4C,
        0x89, 0xFF, 0x31, 0xF6, 0x31, 0xD2, 0x48, 0xC7, 0xC0, 0x1A, 0x00, 0x00,
        0x00, 0x0F, 0x05, 0x48, 0x3D, 0x78, 0x56, 0x00, 0x00, 0x74, 0x02, 0x0F,
        0x0B, 0x48, 0x81, 0xFA, 0x5A, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0F, 0x0B,
        0x4C, 0x89, 0xFF, 0x31, 0xF6, 0x31, 0xD2, 0x48, 0xC7, 0xC0, 0x1A, 0x00,
        0x00, 0x00, 0x0F, 0x05, 0x48, 0xC7, 0xC1, 0x2C, 0x03, 0x00, 0x00, 0x48,
        0xF7, 0xD9, 0x48, 0x39, 0xC8, 0x74, 0x02, 0x0F, 0x0B, 0x4C, 0x89, 0xFF,
        0x31, 0xF6, 0x48, 0xC7, 0xC0, 0x1B, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48,
        0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B, 0x4C, 0x89, 0xFF, 0x31, 0xF6, 0x48,
        0xC7, 0xC2, 0x07, 0x00, 0x00, 0x00, 0x6A, 0x19, 0x58, 0x45, 0x31, 0xD2,
        0x90, 0x0F, 0x05, 0x48, 0xC7, 0xC1, 0x2D, 0x03, 0x00, 0x00, 0x48, 0xF7,
        0xD9, 0x48, 0x39, 0xC8, 0x74, 0x02, 0x0F, 0x0B, 0xB9, 0x00, 0x00, 0x00,
        0x30, 0xFF, 0xC9, 0x75, 0xFC, 0x48, 0xBF, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x03, 0x00, 0x31, 0xF6, 0x48, 0xBA, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x04, 0x00, 0x45, 0x31, 0xD2, 0x41, 0xB8, 0x00, 0x00, 0x00, 0x60,
        0x41, 0xB9, 0x03, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC0, 0x21, 0x00, 0x00,
        0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B, 0x48, 0xBF,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x31, 0xF6, 0x48, 0xC7,
        0xC2, 0x00, 0x00, 0x00, 0x60, 0x41, 0xBA, 0x00, 0x10, 0x00, 0x00, 0x48,
        0xC7, 0xC0, 0x22, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x74,
        0x02, 0x0F, 0x0B, 0x48, 0xC7, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xF4, 0x48, 0xC7, 0xC0, 0x10, 0x00, 0x00, 0x00, 0x31,
        0xFF, 0x0F, 0x05, 0x48, 0x89, 0xC7, 0xBE, 0x00, 0x00, 0x00, 0x00, 0x48,
        0xBA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x48, 0xC7, 0xC0,
        0x11, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xEB, 0xFE,

    };
    @memcpy(buf[0x78..][0..code.len], &code);
    return buf[0..0x1000];
}

/// Собрать весь диск: MBR + GPT + раздел + backup GPT.
fn buildDisk(g: Geometry, disk: []u8, efi: []const u8, kernel: []const u8, init: []const u8, pack: ?[]const u8) !void {
    @memset(disk, 0);
    const sectors = g.diskSectors();
    const part_off = PART_START_LBA * SECTOR;
    try buildPartition(g, disk[part_off..][0 .. g.part_sectors * SECTOR], efi, kernel, init, pack);

    // --- protective MBR (LBA 0) ---
    disk[446 + 4] = 0xEE; // type: GPT protective
    put(u32, disk, 446 + 8, 1); // start LBA
    put(u32, disk, 446 + 12, @intCast(sectors - 1));
    put(u16, disk, 510, 0xAA55);

    // --- записи разделов (LBA 2) — ДО CRC заголовка! ---
    const ent = disk[2 * SECTOR ..][0..128];
    @memcpy(ent[0..16], &ESP_TYPE_GUID);
    @memcpy(ent[16..32], &PART_GUID);
    put(u64, ent, 32, PART_START_LBA);
    put(u64, ent, 40, PART_START_LBA + g.part_sectors - 1);
    put(u64, ent, 48, 0); // attributes
    // name UTF-16 "ESP"
    ent[56] = 'E';
    ent[58] = 'S';
    ent[60] = 'P';

    // --- GPT header (LBA 1) ---
    const hdr = disk[SECTOR..][0..SECTOR];
    @memcpy(hdr[0..8], "EFI PART");
    put(u32, hdr, 8, 0x0001_0000); // revision
    put(u32, hdr, 12, 92); // header size
    put(u32, hdr, 16, 0); // crc (ниже)
    put(u64, hdr, 24, 1); // current LBA
    put(u64, hdr, 32, sectors - 1); // backup LBA
    put(u64, hdr, 40, PART_START_LBA); // first usable
    put(u64, hdr, 48, sectors - 33 - 1); // last usable
    @memcpy(hdr[56..72], &DISK_GUID);
    put(u64, hdr, 72, 2); // entries LBA
    put(u32, hdr, 80, 128); // entry count
    put(u32, hdr, 84, 128); // entry size
    put(u32, hdr, 88, std.hash.Crc32.hash(disk[2 * SECTOR .. (2 + 32) * SECTOR]));
    // --- CRC заголовка ---
    put(u32, hdr, 16, std.hash.Crc32.hash(hdr[0..92]));

    // --- backup GPT: записи (DISK-33) + заголовок (DISK-1) ---
    const be_off = (sectors - 33) * SECTOR;
    @memcpy(disk[be_off..][0 .. 32 * SECTOR], disk[2 * SECTOR .. (2 + 32) * SECTOR]);
    const bh = disk[(sectors - 1) * SECTOR ..][0..SECTOR];
    @memcpy(bh[0..92], hdr[0..92]);
    put(u64, bh, 24, sectors - 1); // current
    put(u64, bh, 32, 1); // backup
    put(u64, bh, 72, sectors - 33); // entries LBA
    put(u32, bh, 16, 0);
    put(u32, bh, 16, std.hash.Crc32.hash(bh[0..92]));
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    var it = try std.process.Args.Iterator.initAllocator(init.minimal.args, gpa);
    defer it.deinit();
    _ = it.next(); // путь exe
    const out_path = it.next() orelse return error.Usage;
    const efi_path = it.next() orelse return error.Usage;
    const kernel_path = it.next() orelse return error.Usage;
    // Необязательный четвёртый аргумент (шапка Usage его обещает):
    // настоящий userspace-ELF, srv-init. Без него —
    // синтетический драйвер п.3.
    const init_path = it.next();
    // Пятый — boot pack (out/<профиль>/boot.pak).
    const pack_path = it.next();

    const efi = try readAll(io, gpa, efi_path, 4 << 20);
    defer gpa.free(efi);
    const kernel = try readAll(io, gpa, kernel_path, 16 << 20);
    defer gpa.free(kernel);
    var init_buf: [0x1000]u8 align(8) = undefined;
    var init_owned: ?[]u8 = null;
    defer if (init_owned) |b| gpa.free(b);
    const initf: []const u8 = if (init_path) |p| blk: {
        const b = try readAll(io, gpa, p, 60 << 20);
        init_owned = b;
        break :blk b;
    } else syntheticInit(&init_buf);

    var pack_owned: ?[]u8 = null;
    defer if (pack_owned) |b| gpa.free(b);
    if (pack_path) |p| pack_owned = try readAll(io, gpa, p, 512 << 20);
    const g = try Geometry.of(&.{ efi.len, kernel.len, initf.len, if (pack_owned) |b| b.len else 0 });
    const disk = try gpa.alloc(u8, @intCast(g.diskSectors() * SECTOR));
    defer gpa.free(disk);
    try buildDisk(g, disk, efi, kernel, initf, pack_owned);

    var out = try std.Io.Dir.cwd().createFile(io, out_path, .{ .truncate = true });
    defer out.close(io);
    try out.writePositionalAll(io, disk, 0);
    std.debug.print("mkimage: {s}: {d} секторов ({d} МиБ), efi={d}Б kernel={d}Б init={d}Б ({s})\n", .{
        out_path, g.diskSectors(), g.diskSectors() * 512 >> 20,
        efi.len,  kernel.len,   initf.len,
        if (init_path != null) "userspace" else "synthetic",
    });
}

fn readAll(io: std.Io, gpa: std.mem.Allocator, path: []const u8, max: usize) ![]u8 {
    var f = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer f.close(io);
    const st = try f.stat(io);
    if (st.size > max) return error.FileTooBig;
    const buf = try gpa.alloc(u8, @intCast(st.size));
    errdefer gpa.free(buf);
    const got = try f.readPositionalAll(io, buf, 0);
    if (got != buf.len) return error.ShortRead;
    return buf;
}

// ---------------------------------------------------------------------------
// Тесты (хост): структура образа — GPT, BPB, корневой каталог, FAT-цепочка.
// ---------------------------------------------------------------------------

test "mkimage: GPT/BPB/каталоги/FAT-цепочка" {
    const gpa = std.testing.allocator;
    const g = Geometry{};
    const disk = try gpa.alloc(u8, @intCast(g.diskSectors() * SECTOR));
    defer gpa.free(disk);

    const efi_data: [700]u8 = @splat(0xDE); // 2 кластера данных
    const kernel_data: [1000]u8 = @splat(0xAD);
    try buildDisk(g, disk, &efi_data, &kernel_data, &kernel_data, null);

    // MBR: 55AA, тип 0xEE.
    try std.testing.expectEqual(@as(u16, 0xAA55), std.mem.readInt(u16, disk[510..512], .little));
    try std.testing.expectEqual(@as(u8, 0xEE), disk[446 + 4]);
    // GPT: "EFI PART", crc валиден.
    try std.testing.expectEqualStrings("EFI PART", disk[SECTOR..][0..8]);
    const hdr = disk[SECTOR..][0..92];
    var hdr_copy: [92]u8 = undefined;
    @memcpy(&hdr_copy, hdr);
    std.mem.writeInt(u32, hdr_copy[16..20], 0, .little);
    try std.testing.expectEqual(std.hash.Crc32.hash(&hdr_copy), std.mem.readInt(u32, hdr[16..20], .little));
    // BPB: 55AA, "FAT16   ", bps 512.
    const part = disk[PART_START_LBA * SECTOR ..][0 .. g.part_sectors * SECTOR];
    try std.testing.expectEqual(@as(u16, 0xAA55), std.mem.readInt(u16, part[510..512], .little));
    try std.testing.expectEqualStrings("FAT16   ", part[54..62]);
    try std.testing.expectEqual(@as(u16, 512), std.mem.readInt(u16, part[11..13], .little));

    // Корневой каталог: EFI + NOMAD.
    const root = part[(RESERVED + FAT_SECTORS) * SECTOR ..][0..SECTOR];
    try std.testing.expectEqualStrings("EFI        ", root[0..11]);
    try std.testing.expectEqual(@as(u8, 0x10), root[11]);
    try std.testing.expectEqualStrings("NOMAD      ", root[32..43]);
    // Порядок кластеров: efi_dir=2, boot_dir=3, nomad_dir=4, bootx64=5.
    const efi_cluster = std.mem.readInt(u16, root[26..28], .little);
    try std.testing.expectEqual(@as(u16, 2), efi_cluster);
    // «.» на себя, «..» на родителя (корень — 0): без них каталог битый.
    const dots = part[g.clusterOff(efi_cluster)..][0..64];
    try std.testing.expectEqualStrings(".          ", dots[0..11]);
    try std.testing.expectEqual(efi_cluster, std.mem.readInt(u16, dots[26..28], .little));
    try std.testing.expectEqualStrings("..         ", dots[32..43]);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, dots[58..60], .little));
    const boot_entry = part[g.clusterOff(efi_cluster) + 64 ..][0..32];
    try std.testing.expectEqualStrings("BOOT       ", boot_entry[0..11]);
    const boot_cluster = std.mem.readInt(u16, boot_entry[26..28], .little);
    const bx_entry = part[g.clusterOff(boot_cluster) + 64 ..][0..32];
    try std.testing.expectEqualStrings("BOOTX64 EFI", bx_entry[0..11]);
    // FAT-цепочка: кластер 5 -> 6 -> FFFF (700Б = 2 кластера).
    const fat: []const u16 = @as([*]const u16, @ptrCast(@alignCast(part.ptr + RESERVED * SECTOR)))[0 .. g.clusters() + 2];
    try std.testing.expectEqual(@as(u16, 6), fat[5]);
    try std.testing.expectEqual(@as(u16, 0xFFFF), fat[6]);
    // Данные файла на месте.
    try std.testing.expectEqual(@as(u8, 0xDE), part[g.clusterOff(5)]);
}

test "mkimage: boot pack ложится третьим файлом /nomad" {
    const gpa = std.testing.allocator;
    const g = Geometry{};
    const disk = try gpa.alloc(u8, @intCast(g.diskSectors() * SECTOR));
    defer gpa.free(disk);
    const blob: [3000]u8 = @splat(0x5A);
    const pack: [1500]u8 = @splat(0xC3);
    try buildDisk(g, disk, &blob, &blob, &blob, &pack);
    const part = disk[PART_START_LBA * SECTOR ..][0 .. g.part_sectors * SECTOR];
    const root = part[(RESERVED + FAT_SECTORS) * SECTOR ..][0..SECTOR];
    const nomad_cluster = std.mem.readInt(u16, root[32 + 26 ..][0..2], .little);
    const e = part[g.clusterOff(nomad_cluster) + 128 ..][0..32];
    try std.testing.expectEqualStrings("BOOT    PAK", e[0..11]);
    try std.testing.expectEqual(@as(u32, 1500), std.mem.readInt(u32, e[28..32], .little));
    const first = std.mem.readInt(u16, e[26..28], .little);
    try std.testing.expectEqual(@as(u8, 0xC3), part[g.clusterOff(first)]);
}

test "mkimage: раздел растёт под большой boot pack" {
    const gpa = std.testing.allocator;
    // Всё, что входило раньше, лежит в прежнем образе.
    const small = try Geometry.of(&.{ 90_000, 1 << 20, 80_000, 28 << 20 });
    try std.testing.expectEqual(Geometry{}, small);

    const pack = try gpa.alloc(u8, 70 << 20);
    defer gpa.free(pack);
    for (pack, 0..) |*b, i| b.* = @truncate(i / 511);
    const blob: [3000]u8 = @splat(0x5A);
    const g = try Geometry.of(&.{ blob.len, blob.len, blob.len, pack.len });
    try std.testing.expect(g.cluster > 1 and g.clusters() >= 4085 and g.clusters() <= CLUSTERS_MAX);
    const disk = try gpa.alloc(u8, @intCast(g.diskSectors() * SECTOR));
    defer gpa.free(disk);
    try buildDisk(g, disk, &blob, &blob, &blob, pack);
    const part = disk[PART_START_LBA * SECTOR ..][0 .. g.part_sectors * SECTOR];
    try std.testing.expectEqual(@as(u8, @intCast(g.cluster)), part[13]);
    try std.testing.expectEqual(@as(u32, @intCast(g.part_sectors)), std.mem.readInt(u32, part[32..36], .little));
    // Файл собирается обратно по цепочке FAT.
    const fat: []const u16 = @as([*]const u16, @ptrCast(@alignCast(part.ptr + RESERVED * SECTOR)))[0 .. g.clusters() + 2];
    const root = part[(RESERVED + FAT_SECTORS) * SECTOR ..][0..SECTOR];
    const nomad = part[g.clusterOff(std.mem.readInt(u16, root[32 + 26 ..][0..2], .little))..];
    var cluster = std.mem.readInt(u16, nomad[128 + 26 ..][0..2], .little);
    var at: usize = 0;
    while (at < pack.len) : (cluster = fat[cluster]) {
        const take = @min(g.cluster * SECTOR, pack.len - at);
        try std.testing.expectEqualSlices(u8, pack[at..][0..take], part[g.clusterOff(cluster)..][0..take]);
        at += take;
    }
    try std.testing.expectEqual(@as(u16, 0xFFFF), cluster);
}
