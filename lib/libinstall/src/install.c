/* The installation, a piece per call. */
#include <nomad/install.h>
#include <nomad/fsfile.h>
#include <stdio.h>
#include <string.h>

#define MIB (UINT64_C(1) << 20)
/* The boot partition holds the kernel and the packs of two releases and to
 * spare. FAT32 begins here, which every firmware reads. */
#define BOOT_BYTES (512 * MIB)
#define SOURCE "/system/install/"

/* The boot partition's files, in the order they are written: the loader is
 * the last, after all else is on the disk. */
static const struct {
    const char *name, *dir, *to;
} boot_files[] = {
    {"kernel.elf", "/nomad", "/nomad/kernel.elf"},
    {"init.elf", "/nomad", "/nomad/init.elf"},
    {"boot.pak", "/nomad", "/nomad/boot.pak"},
    {"BOOTX64.EFI", "/EFI/BOOT", "/EFI/BOOT/BOOTX64.EFI"},
};
#define BOOT_FILES (sizeof boot_files / sizeof *boot_files)
#define PACK 2u
#define LOADER 3u
/* What asks the loader to enter this system in the firmware's list
 * (stand, modules/firmware/boot_entry.zig). */
#define REQUEST "/nomad/boot-entry.req"

static uint64_t le(const unsigned char *p, unsigned n) {
    uint64_t v = 0;
    while (n--)
        v = v << 8 | p[n];
    return v;
}

void nm_install_guid_text(char out[37], const uint8_t guid[16]) {
    static const uint8_t order[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    static const char hex[] = "0123456789abcdef";
    unsigned n = 0;
    for (unsigned i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out[n++] = '-';
        out[n++] = hex[guid[order[i]] >> 4];
        out[n++] = hex[guid[order[i]] & 15];
    }
    out[n] = 0;
}

/* include/abi/bootcfg's var_id: FNV-1a. */
static uint64_t var_id(const char *name) {
    uint64_t hash = UINT64_C(0xCBF29CE484222325);
    for (; *name; name++)
        hash = (hash ^ (unsigned char)*name) * UINT64_C(0x100000001B3);
    return hash;
}

int nm_install_find_guid(int (*read)(void *ctx, uint64_t at, void *out, size_t len), void *ctx, uint64_t *at) {
    /* The pack (include/abi/bootpak): its file facts-fs.bin. */
    unsigned char h[64];
    if (read(ctx, 0, h, sizeof h) != 0 || memcmp(h, "NMDBPAK1", 8) != 0 || le(h + 8, 4) != 1 || le(h + 24, 8) != 64)
        return -1;
    uint64_t count = le(h + 12, 4), total = le(h + 16, 8), base = 0, len = 0;
    for (uint64_t i = 0; i < count && i < 256 && !base; i++) {
        if (read(ctx, 64 + 64 * i, h, sizeof h) != 0)
            return -1;
        if (strncmp((const char *)h, "facts-fs.bin", 48) == 0) {
            base = le(h + 48, 8);
            len = le(h + 56, 8);
        }
    }
    if (!base || base > total || len > total - base || len < 40)
        return -1;
    /* The page of facts (include/abi/bootcfg): the text of fs.root.guid. */
    if (read(ctx, base, h, 40) != 0 || le(h, 8) != 5)
        return -1;
    uint64_t vars = le(h + 8, 8), entries = le(h + 16, 8), strings = le(h + 24, 8), strings_len = le(h + 32, 8);
    if (vars > 4096 || entries > len || vars * 40 > len - entries || strings > len || strings_len > len - strings)
        return -1;
    for (uint64_t i = 0; i < vars; i++) {
        if (read(ctx, base + entries + 40 * i, h, 40) != 0)
            return -1;
        if (le(h, 8) != var_id("fs.root.guid"))
            continue;
        uint64_t off = le(h + 24, 8), text = le(h + 32, 8);
        if (le(h + 8, 8) != 2 || off > strings_len || text > strings_len - off || text < 36 || text > 37)
            return -1;
        char guid[36];
        if (read(ctx, base + strings + off, guid, sizeof guid) != 0)
            return -1;
        for (unsigned k = 0; k < 36; k++) {
            bool dash = k == 8 || k == 13 || k == 18 || k == 23;
            if (dash ? guid[k] != '-' : !strchr("0123456789abcdefABCDEF", guid[k]) || !guid[k])
                return -1;
        }
        *at = base + strings + off;
        return 0;
    }
    return -1;
}

/* --- The list ------------------------------------------------------------- */

/* The next line of the list, without its end; empty at the end of it. */
static uint64_t list_line(struct nm_install *in, char *out, size_t cap) {
    size_t n = 0;
    for (;;) {
        if (in->used == in->have) {
            in->used = 0;
            uint64_t status = in->io.read(in->io.self, in->list, in->list_at, in->buf, sizeof in->buf, &in->have);
            if (status != NM_FS_OK)
                return status;
            in->list_at += in->have;
            if (in->have == 0)
                break;
        }
        char c = in->buf[in->used++];
        if (c == '\n')
            break;
        if (n + 1 == cap)
            return NM_FS_E_NAME_TOO_LONG;
        out[n++] = c;
    }
    out[n] = 0;
    return NM_FS_OK;
}

static const char *number(const char *p, uint64_t *out) {
    uint64_t v = 0;
    const char *start = p;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (v > (UINT64_MAX - 9) / 10)
            return nullptr;
        v = v * 10 + (uint64_t)(*p - '0');
    }
    *out = v;
    return p == start ? nullptr : p;
}

static void at_path(struct nm_install *in, const char *path) {
    snprintf(in->path, sizeof in->path, "%s", path);
}

uint64_t nm_install_init(struct nm_install *in, const struct nm_install_io *io) {
    *in = (struct nm_install){.io = *io};
    at_path(in, SOURCE "list");
    uint64_t status = in->io.open(in->io.self, SOURCE "list", &in->list);
    if (status != NM_FS_OK)
        return status;
    /* `nomad-install 1 <bytes> <release's folder>` */
    static const char head[] = "nomad-install 1 ";
    char line[NM_INSTALL_PATH];
    status = list_line(in, line, sizeof line);
    const char *p = line + sizeof head - 1;
    if (status == NM_FS_OK && (strncmp(line, head, sizeof head - 1) != 0 || !(p = number(p, &in->total)) || *p++ != ' ' ||
                               strncmp(p, "releases/", 9) != 0 || strlen(p) >= sizeof in->release))
        status = NM_FS_E_UNSUPPORTED;
    if (status != NM_FS_OK) {
        in->io.close(in->io.self, in->list);
        in->list = 0;
        return status;
    }
    in->release_len = strlen(p);
    memcpy(in->release, p, in->release_len + 1);
    in->path[0] = 0;
    return NM_FS_OK;
}

uint64_t nm_install_least(const struct nm_install *in) {
    /* Twice over: an update keeps the release it replaces. */
    return BOOT_BYTES + (2 * in->total + 512 * MIB) / MIB * MIB;
}

uint64_t nm_install_disks(struct nm_install *in, struct nm_fs_disk_row *rows, unsigned *count) {
    uint64_t cursor = 0;
    *count = 0;
    do {
        unsigned got = 0;
        uint64_t next = 0;
        uint64_t status = in->io.disks(in->io.self, cursor, rows + *count, NM_INSTALL_ROWS - *count, &got, &next);
        if (status != NM_FS_OK)
            return status;
        *count += got;
        if (next != 0 && (got == 0 || next <= cursor || *count == NM_INSTALL_ROWS))
            break;
        cursor = next;
    } while (cursor != 0);
    return NM_FS_OK;
}

/* --- The place -------------------------------------------------------------- */

static int new_guid(struct nm_install *in, uint8_t guid[16]) {
    if (in->io.random(in->io.self, guid, 16) != 0)
        return -1;
    guid[7] = (uint8_t)((guid[7] & 0x0f) | 0x40); /* version 4, as it lies on a disk */
    guid[8] = (uint8_t)((guid[8] & 0x3f) | 0x80);
    return 0;
}

uint64_t nm_install_choose(struct nm_install *in, const struct nm_fs_disk_row *rows, const struct nm_install_place *place,
                           int by_default) {
    const struct nm_fs_disk_row *disk = &rows[place->disk];
    if (in->list == 0 || in->claimed || in->stage != NM_INSTALL_PLACE)
        return NM_FS_E_BUSY;
    if (place->bytes < nm_install_least(in))
        return NM_FS_E_NOSPC;
    in->media_id = disk->media_id;
    in->flags = place->kind == NM_PLACE_WHOLE ? NM_FS_INSTALL_WHOLE : 0;
    in->by_default = by_default;
    in->frame = (struct nm_fs_install_frame){
        .start = place->start, .bytes = place->bytes, .boot_bytes = BOOT_BYTES, .count = place->count};
    memcpy(in->frame.disk, disk->guid, 16);
    for (unsigned i = 0; i < place->count; i++)
        in->frame.replaced[i] = place->replaced[i];
    if (new_guid(in, in->frame.boot_guid) != 0 || new_guid(in, in->frame.root_guid) != 0 ||
        (in->flags && new_guid(in, in->frame.new_disk) != 0))
        return NM_FS_E_IO;
    /* What the firmware's list has for the loaders' partitions that go. */
    in->gone_count = 0;
    unsigned end = place->kind == NM_PLACE_WHOLE ? place->end : place->row + place->count;
    for (unsigned i = place->row; i < end && in->gone_count < NM_INSTALL_GONE; i++)
        if (nm_install_loaders(&rows[i]))
            memcpy(in->gone[in->gone_count++], rows[i].guid, 16);
    /* Its volumes will be called by its name. */
    snprintf(in->volume[0], sizeof in->volume[0], "/%.*s", (int)sizeof disk->volume, (const char *)disk->volume);
    at_path(in, in->volume[0]);
    return NM_FS_OK;
}

/* --- The steps ------------------------------------------------------------- */

static void copy_end(struct nm_install *in) {
    if (!in->copying)
        return;
    in->io.close(in->io.self, in->from);
    in->io.close(in->io.self, in->to);
    in->copying = 0;
}

static uint64_t copy_begin(struct nm_install *in, const char *from, const char *to, uint64_t size) {
    at_path(in, from);
    uint64_t status = in->io.open(in->io.self, from, &in->from);
    if (status != NM_FS_OK)
        return status;
    at_path(in, to);
    status = in->io.create(in->io.self, to, NM_FS_KIND_FILE, &in->to);
    if (status != NM_FS_OK) {
        in->io.close(in->io.self, in->from);
        return status;
    }
    in->copying = 1;
    in->offset = 0;
    in->size = size;
    return NM_FS_OK;
}

/* A piece more of the file being copied; `copying` drops at its end. */
static uint64_t copy_more(struct nm_install *in) {
    uint64_t n = 0;
    uint64_t status = in->io.copy(in->io.self, in->from, in->to, in->offset, &n);
    if (status != NM_FS_OK)
        return status;
    in->offset += n;
    in->done += n;
    if (n != 0)
        return NM_FS_OK;
    /* UINT64_MAX: a boot file, whose size the list does not tell. */
    if (in->size != UINT64_MAX && in->offset != in->size)
        return NM_FS_E_IO;
    copy_end(in);
    return NM_FS_OK;
}

static uint64_t make_dir(struct nm_install *in, const char *path) {
    uint64_t dir;
    at_path(in, path);
    uint64_t status = in->io.create(in->io.self, path, NM_FS_KIND_DIR, &dir);
    if (status == NM_FS_OK)
        in->io.close(in->io.self, dir);
    return status == NM_FS_E_EXISTS ? NM_FS_OK : status;
}

/* Everything written so far is on the disk. */
static uint64_t flush(struct nm_install *in, unsigned volume) {
    uint64_t root;
    at_path(in, in->volume[volume]);
    uint64_t status = in->io.open(in->io.self, in->volume[volume], &root);
    if (status != NM_FS_OK)
        return status;
    status = in->io.sync(in->io.self, root);
    in->io.close(in->io.self, root);
    return status;
}

static uint64_t step_place(struct nm_install *in) {
    uint64_t parts[2] = {0, 0};
    uint64_t status = in->io.install(in->io.self, in->media_id, in->flags, &in->frame, parts);
    if (status != NM_FS_OK)
        return status;
    in->claimed = 1;
    char disk[72]; /* a slash and a volume's name */
    snprintf(disk, sizeof disk, "%.71s", in->volume[0]);
    for (unsigned i = 0; i < 2; i++)
        snprintf(in->volume[i], sizeof in->volume[i], "%s.%u", disk, (unsigned)parts[i]);
    in->stage = NM_INSTALL_FILES;
    return NM_FS_OK;
}

static uint64_t step_files(struct nm_install *in) {
    if (in->copying)
        return copy_more(in);
    char line[NM_INSTALL_PATH], from[NM_INSTALL_PATH], to[NM_INSTALL_PATH + sizeof in->volume[1]];
    uint64_t status = list_line(in, line, sizeof line);
    if (status != NM_FS_OK)
        return status;
    if (!line[0]) {
        in->stage = NM_INSTALL_BOOT;
        in->file = 0;
        return NM_FS_OK;
    }
    /* `d <path>`, `f <size> <path>` */
    at_path(in, line);
    uint64_t size = 0;
    const char *path = line[0] == 'f' && line[1] == ' ' ? number(line + 2, &size) : line + 1;
    if ((line[0] != 'd' && line[0] != 'f') || !path || *path++ != ' ' || !*path)
        return NM_FS_E_UNSUPPORTED;
    if (snprintf(to, sizeof to, "%s/%s", in->volume[1], path) >= NM_INSTALL_PATH)
        return NM_FS_E_NAME_TOO_LONG;
    if (line[0] == 'd')
        return make_dir(in, to);
    /* The running system shows its release as /system. */
    bool release = strncmp(path, in->release, in->release_len) == 0 && path[in->release_len] == '/';
    if (snprintf(from, sizeof from, "%s%s", release ? "/system" : "/", release ? path + in->release_len : path) >=
        (int)sizeof from)
        return NM_FS_E_NAME_TOO_LONG;
    return copy_begin(in, from, to, size);
}

static int pack_read(void *ctx, uint64_t at, void *out, size_t len) {
    struct nm_install *in = ctx;
    size_t n = 0;
    return in->io.read(in->io.self, in->to, at, out, len, &n) == NM_FS_OK && n == len ? 0 : -1;
}

/* The new system finds its root volume by the GUID in its boot pack. */
static uint64_t name_the_root(struct nm_install *in, const char *path) {
    uint64_t at;
    char guid[37], back[36];
    uint64_t status = in->io.open(in->io.self, path, &in->to);
    if (status != NM_FS_OK)
        return status;
    nm_install_guid_text(guid, in->frame.root_guid);
    if (nm_install_find_guid(pack_read, in, &at) != 0)
        status = NM_FS_E_UNSUPPORTED;
    if (status == NM_FS_OK)
        status = in->io.write(in->io.self, in->to, at, guid, 36);
    if (status == NM_FS_OK && (pack_read(in, at, back, 36) != 0 || memcmp(back, guid, 36) != 0))
        status = NM_FS_E_IO;
    in->io.close(in->io.self, in->to);
    return status;
}

static uint64_t write_request(struct nm_install *in) {
    char text[32 + NM_INSTALL_GONE * 42];
    size_t len = (size_t)snprintf(text, sizeof text, "nomad-boot-entry 1 %s\n", in->by_default ? "first" : "last");
    for (unsigned i = 0; i < in->gone_count; i++) {
        char guid[37];
        nm_install_guid_text(guid, in->gone[i]);
        len += (size_t)snprintf(text + len, sizeof text - len, "gone %s\n", guid);
    }
    char path[sizeof in->volume[0] + sizeof REQUEST];
    uint64_t file;
    snprintf(path, sizeof path, "%s%s", in->volume[0], REQUEST);
    at_path(in, path);
    uint64_t status = in->io.create(in->io.self, path, NM_FS_KIND_FILE, &file);
    if (status != NM_FS_OK)
        return status;
    status = in->io.write(in->io.self, file, 0, text, len);
    in->io.close(in->io.self, file);
    return status;
}

static uint64_t boot_file(struct nm_install *in, unsigned file) {
    char from[96], to[sizeof in->volume[0] + 32], dir[sizeof to];
    snprintf(from, sizeof from, SOURCE "boot/%s", boot_files[file].name);
    snprintf(to, sizeof to, "%s%s", in->volume[0], boot_files[file].to);
    /* Its folder, a level at a time. */
    for (const char *p = boot_files[file].dir; p; ) {
        p = strchr(p + 1, '/');
        int n = p ? (int)(p - boot_files[file].dir) : (int)strlen(boot_files[file].dir);
        snprintf(dir, sizeof dir, "%s%.*s", in->volume[0], n, boot_files[file].dir);
        uint64_t status = make_dir(in, dir);
        if (status != NM_FS_OK)
            return status;
    }
    return copy_begin(in, from, to, UINT64_MAX);
}

static uint64_t step_boot(struct nm_install *in) {
    if (in->copying) {
        uint64_t status = copy_more(in);
        if (status != NM_FS_OK || in->copying)
            return status;
        if (in->file == PACK) {
            char path[NM_INSTALL_PATH];
            memcpy(path, in->path, sizeof path);
            if ((status = name_the_root(in, path)) != NM_FS_OK)
                return status;
        }
        in->file++;
        return NM_FS_OK;
    }
    if (in->file < LOADER)
        return boot_file(in, in->file);
    uint64_t status = write_request(in);
    if (status == NM_FS_OK)
        status = flush(in, 1);
    if (status == NM_FS_OK)
        status = flush(in, 0);
    if (status == NM_FS_OK)
        in->stage = NM_INSTALL_LOADER;
    return status;
}

static uint64_t step_loader(struct nm_install *in) {
    uint64_t status;
    if (in->file == LOADER && !in->copying)
        return boot_file(in, LOADER);
    if (in->copying) {
        status = copy_more(in);
        if (status == NM_FS_OK && !in->copying)
            in->file++;
        return status;
    }
    status = in->io.installed(in->io.self, in->media_id);
    if (status != NM_FS_OK)
        return status;
    in->claimed = 0;
    in->io.close(in->io.self, in->list);
    in->list = 0;
    in->stage = NM_INSTALL_DONE;
    in->done = in->total;
    in->path[0] = 0;
    return NM_FS_OK;
}

uint64_t nm_install_step(struct nm_install *in) {
    uint64_t status = NM_FS_OK;
    switch (in->stage) {
    case NM_INSTALL_PLACE: status = in->frame.bytes ? step_place(in) : NM_FS_E_BAD_PATH; break;
    case NM_INSTALL_FILES: status = step_files(in); break;
    case NM_INSTALL_BOOT: status = step_boot(in); break;
    case NM_INSTALL_LOADER: status = step_loader(in); break;
    case NM_INSTALL_DONE: return NM_FS_OK;
    }
    if (status != NM_FS_OK)
        nm_install_abandon(in);
    return status;
}

void nm_install_abandon(struct nm_install *in) {
    copy_end(in);
    if (in->list)
        in->io.close(in->io.self, in->list);
    in->list = 0;
    if (in->claimed)
        (void)in->io.installed(in->io.self, in->media_id);
    in->claimed = 0;
}
