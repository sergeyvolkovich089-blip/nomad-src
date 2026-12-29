/* Host tests for libinstall's engine over a model of the file server. */
#include <nomad/fsfile.h>
#include <nomad/install.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures, checks;

#define CHECK(cond)                                                                                     \
    do {                                                                                                \
        checks++;                                                                                       \
        if (!(cond)) {                                                                                  \
            failures++;                                                                                 \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);                   \
        }                                                                                               \
    } while (0)

/* --- The model: a tree of paths ----------------------------------------- */

#define NODES 64
#define PIECE 1000u /* what one COPY moves */

static struct node {
    char path[256];
    bool dir;
    unsigned char *bytes;
    size_t len;
} nodes[NODES];
static unsigned node_count;
static int open_handles[NODES];
static bool claimed;
static unsigned installs, finishes, syncs, calls, fail_at;
static struct nm_fs_install_frame seen;
static char loader_seen_with[8]; /* what was there when the loader appeared */
static unsigned char next_random;

static bool fails(void) {
    calls++;
    return fail_at && calls == fail_at;
}

static struct node *find(const char *path) {
    for (unsigned i = 0; i < node_count; i++)
        if (strcmp(nodes[i].path, path) == 0)
            return &nodes[i];
    return nullptr;
}

static struct node *add(const char *path, bool dir, const void *bytes, size_t len) {
    if (node_count == NODES || strlen(path) >= sizeof nodes->path)
        abort();
    struct node *n = &nodes[node_count++];
    *n = (struct node){.dir = dir, .len = len};
    memcpy(n->path, path, strlen(path) + 1);
    if (len) {
        n->bytes = malloc(len);
        memcpy(n->bytes, bytes, len);
    }
    return n;
}

static uint64_t m_open(void *self, const char *path, uint64_t *handle) {
    (void)self;
    if (fails())
        return NM_FS_E_IO;
    struct node *n = find(path);
    if (!n)
        return NM_FS_E_NOT_FOUND;
    open_handles[n - nodes]++;
    *handle = (uint64_t)(n - nodes) + 1;
    return NM_FS_OK;
}

static uint64_t m_create(void *self, const char *path, unsigned kind, uint64_t *handle) {
    (void)self;
    if (fails())
        return NM_FS_E_IO;
    if (find(path))
        return NM_FS_E_EXISTS;
    char parent[256];
    snprintf(parent, sizeof parent, "%s", path);
    *strrchr(parent, '/') = 0;
    struct node *up = find(parent);
    if (!up || !up->dir)
        return NM_FS_E_NOT_FOUND;
    CHECK(claimed);
    if (strstr(path, "BOOTX64.EFI"))
        snprintf(loader_seen_with, sizeof loader_seen_with, "%d%d", find("/sata0a.4/nomad/boot.pak") != nullptr, (int)syncs);
    struct node *n = add(path, kind == NM_FS_KIND_DIR, nullptr, 0);
    open_handles[n - nodes]++;
    *handle = (uint64_t)(n - nodes) + 1;
    return NM_FS_OK;
}

static void put(struct node *n, uint64_t offset, const void *bytes, size_t len) {
    if (offset + len > n->len) {
        n->bytes = realloc(n->bytes, offset + len);
        n->len = offset + len;
    }
    memcpy(n->bytes + offset, bytes, len);
}

static uint64_t m_copy(void *self, uint64_t from, uint64_t to, uint64_t offset, uint64_t *n) {
    (void)self;
    if (fails())
        return NM_FS_E_IO;
    struct node *a = &nodes[from - 1], *b = &nodes[to - 1];
    CHECK(open_handles[from - 1] > 0 && open_handles[to - 1] > 0);
    *n = offset >= a->len ? 0 : a->len - offset < PIECE ? a->len - offset : PIECE;
    if (*n)
        put(b, offset, a->bytes + offset, (size_t)*n);
    return NM_FS_OK;
}

static uint64_t m_read(void *self, uint64_t handle, uint64_t offset, void *out, size_t len, size_t *n) {
    (void)self;
    if (fails())
        return NM_FS_E_IO;
    struct node *a = &nodes[handle - 1];
    CHECK(open_handles[handle - 1] > 0);
    *n = offset >= a->len ? 0 : a->len - offset < len ? (size_t)(a->len - offset) : len;
    if (*n)
        memcpy(out, a->bytes + offset, *n);
    return NM_FS_OK;
}

static uint64_t m_write(void *self, uint64_t handle, uint64_t offset, const void *bytes, size_t len) {
    (void)self;
    if (fails())
        return NM_FS_E_IO;
    put(&nodes[handle - 1], offset, bytes, len);
    return NM_FS_OK;
}

static uint64_t m_sync(void *self, uint64_t handle) {
    (void)self;
    (void)handle;
    if (fails())
        return NM_FS_E_IO;
    syncs++;
    return NM_FS_OK;
}

static void m_close(void *self, uint64_t handle) {
    (void)self;
    CHECK(handle != 0 && open_handles[handle - 1] > 0);
    open_handles[handle - 1]--;
}

static int m_random(void *self, void *out, size_t len) {
    (void)self;
    memset(out, ++next_random * 0x11, len);
    return 0;
}

static struct nm_fs_disk_row disk_rows[NM_INSTALL_ROWS];
static unsigned disk_count;

static uint64_t m_disks(void *self, uint64_t cursor, struct nm_fs_disk_row *rows, unsigned max, unsigned *count,
                        uint64_t *next) {
    (void)self;
    *count = 0;
    while (*count < 3 && *count < max && cursor < disk_count)
        rows[(*count)++] = disk_rows[cursor++];
    *next = cursor < disk_count ? cursor : 0;
    return NM_FS_OK;
}

static uint64_t m_install(void *self, uint64_t media_id, uint64_t flags, const struct nm_fs_install_frame *frame,
                          uint64_t parts[2]) {
    (void)self;
    (void)flags;
    if (fails())
        return NM_FS_E_NOT_FOUND;
    CHECK(media_id == 7 && !claimed);
    installs++;
    claimed = true;
    seen = *frame;
    parts[0] = 4;
    parts[1] = 5;
    add("/sata0a.4", true, nullptr, 0);
    add("/sata0a.5", true, nullptr, 0);
    return NM_FS_OK;
}

static uint64_t m_installed(void *self, uint64_t media_id) {
    (void)self;
    CHECK(media_id == 7 && claimed);
    if (fails())
        return NM_FS_E_IO;
    claimed = false;
    finishes++;
    return NM_FS_OK;
}

static const struct nm_install_io model = {
    nullptr, m_disks, m_install, m_installed, m_open, m_create, m_copy, m_read, m_write, m_sync, m_close, m_random,
};

/* --- A boot pack ---------------------------------------------------------- */

static void le(unsigned char *p, uint64_t v, unsigned n) {
    for (unsigned i = 0; i < n; i++)
        p[i] = (unsigned char)(v >> (8 * i));
}

static uint64_t fnv(const char *s) {
    uint64_t h = UINT64_C(0xCBF29CE484222325);
    for (; *s; s++)
        h = (h ^ (unsigned char)*s) * UINT64_C(0x100000001B3);
    return h;
}

#define PACK_BYTES 12288u
#define GUID_AT (8192u + 512 + 7)

static void make_pack(unsigned char *p) {
    memset(p, 0, PACK_BYTES);
    memcpy(p, "NMDBPAK1", 8);
    le(p + 8, 1, 4);
    le(p + 12, 2, 4);
    le(p + 16, PACK_BYTES, 8);
    le(p + 24, 64, 8);
    memcpy(p + 64, "boot.plan", 9);
    le(p + 64 + 48, 4096, 8);
    le(p + 64 + 56, 10, 8);
    memcpy(p + 128, "facts-fs.bin", 12);
    le(p + 128 + 48, 8192, 8);
    le(p + 128 + 56, 1024, 8);
    unsigned char *f = p + 8192;
    le(f, 5, 8);
    le(f + 8, 2, 8);
    le(f + 16, 64, 8);
    le(f + 24, 512, 8);
    le(f + 32, 64, 8);
    le(f + 64, fnv("fs.release"), 8);
    le(f + 64 + 8, 1, 8);
    le(f + 104, fnv("fs.root.guid"), 8);
    le(f + 104 + 8, 2, 8);
    le(f + 104 + 24, 7, 8);
    le(f + 104 + 32, 37, 8);
    memcpy(p + GUID_AT, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", 36);
}

static unsigned char pack[PACK_BYTES];

static int pack_read(void *ctx, uint64_t at, void *out, size_t len) {
    (void)ctx;
    if (at > PACK_BYTES || len > PACK_BYTES - at)
        return -1;
    memcpy(out, pack + at, len);
    return 0;
}

static void test_pack(void) {
    uint64_t at = 0;
    make_pack(pack);
    CHECK(nm_install_find_guid(pack_read, nullptr, &at) == 0 && at == GUID_AT);
    /* Another name, a wrong type, a length that is no GUID's, no GUID. */
    static const struct {
        unsigned at;
        unsigned char v;
    } broken[] = {{0, 'X'},          {8, 2},           {128, 'x'},          {128 + 50, 1},     {8192, 4},
                  {8192 + 104, 0},   {8192 + 112, 1},  {8192 + 104 + 32, 3}, {8192 + 104 + 25, 9}, {GUID_AT + 8, 'a'},
                  {GUID_AT + 3, 'z'}, {8192 + 17, 9},  {8192 + 25, 99}};
    for (size_t i = 0; i < sizeof broken / sizeof *broken; i++) {
        make_pack(pack);
        pack[broken[i].at] = broken[i].v;
        CHECK(nm_install_find_guid(pack_read, nullptr, &at) != 0);
    }
    /* Whatever the bytes are, nothing outside the pack is asked for. */
    srand(1);
    for (int round = 0; round < 20000; round++) {
        make_pack(pack);
        for (int k = 0; k < 3; k++)
            pack[(rand() % 2 ? 8192 : 0) + rand() % 320] = (unsigned char)rand();
        if (nm_install_find_guid(pack_read, nullptr, &at) == 0)
            CHECK(at <= PACK_BYTES - 36);
    }
}

/* --- The places ------------------------------------------------------------ */

#define GB UINT64_C(1000000000)

static struct nm_fs_disk_row row(unsigned kind, uint64_t start, uint64_t bytes, const char *name, unsigned content,
                                 const uint8_t *type, uint8_t guid) {
    struct nm_fs_disk_row r = {.media_id = 7, .start = start, .bytes = bytes, .kind = kind, .content = content};
    memcpy(r.name, name, strlen(name));
    memcpy(r.volume, "sata0a", 7);
    if (type)
        memcpy(r.type_guid, type, 16);
    memset(r.guid, guid, 16);
    return r;
}

static const uint8_t efi[16] = {0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b};
static const uint8_t nomad_root[16] = {0xa4, 0xae, 0xc5, 0xe6, 0x10, 0x51, 0xfa, 0x45,
                                       0x82, 0xe7, 0x1b, 0x72, 0x9b, 0xd0, 0xa6, 0xfb};
static const uint8_t data_type[16] = {0xa2, 0xa0, 0xd0, 0xeb};

static void fill_disks(void) {
    disk_count = 0;
    struct nm_fs_disk_row head = row(NM_FS_DISK_WHOLE, 0, 512 * GB, "Samsung SSD 860", 0, nullptr, 0xd1);
    head.flags = NM_FS_DISK_DIVIDES;
    disk_rows[disk_count++] = head;
    disk_rows[disk_count++] = row(NM_FS_DISK_PART, GB, GB, "EFI system partition", NM_FS_FORMAT_FAT, efi, 1);
    disk_rows[disk_count++] = row(NM_FS_DISK_PART, 2 * GB, 200 * GB, "Basic data partition", NM_FS_CONTENT_NTFS, data_type, 2);
    disk_rows[disk_count++] = row(NM_FS_DISK_FREE, 202 * GB, 50 * GB, "", 0, nullptr, 0);
    disk_rows[disk_count++] = row(NM_FS_DISK_PART, 252 * GB, GB, "Nomad boot", NM_FS_FORMAT_FAT, efi, 3);
    disk_rows[disk_count++] = row(NM_FS_DISK_PART, 253 * GB, 100 * GB, "Nomad", NM_FS_FORMAT_HLFS, nomad_root, 4);
    disk_rows[disk_count++] = row(NM_FS_DISK_FREE, 353 * GB, GB / 10, "", 0, nullptr, 0);
    struct nm_fs_disk_row stick = row(NM_FS_DISK_WHOLE, 0, 16 * GB, "stick", 0, nullptr, 0xd2);
    stick.flags = NM_FS_DISK_IN_USE | NM_FS_DISK_DIVIDES;
    disk_rows[disk_count++] = stick;
    disk_rows[disk_count++] = row(NM_FS_DISK_FREE, GB, 15 * GB, "", 0, nullptr, 0);
    /* A disk with a table that is not sound: only as a whole. */
    disk_rows[disk_count++] = row(NM_FS_DISK_WHOLE, 0, 64 * GB, "old", 0, nullptr, 0);
    disk_rows[disk_count++] = row(NM_FS_DISK_PART, GB, 60 * GB, "", NM_FS_CONTENT_EXT, nullptr, 0);
}

static void test_places(void) {
    struct nm_install_place p[NM_INSTALL_PLACES];
    fill_disks();
    unsigned n = nm_install_places(disk_rows, disk_count, 2 * GB, p, NM_INSTALL_PLACES);
    CHECK(n == 5);
    CHECK(p[0].kind == NM_PLACE_NOMAD && p[0].count == 2 && p[0].start == 252 * GB && p[0].bytes == 101 * GB);
    CHECK(p[0].replaced[0].guid[0] == 3 && p[0].replaced[1].guid[0] == 4 && p[0].replaced[1].start == 253 * GB);
    CHECK(p[1].kind == NM_PLACE_FREE && p[1].start == 202 * GB && p[1].count == 0);
    CHECK(p[2].kind == NM_PLACE_PART && p[2].row == 2 && p[2].replaced[0].bytes == 200 * GB);
    CHECK(p[3].kind == NM_PLACE_WHOLE && p[3].disk == 0);
    CHECK(p[4].kind == NM_PLACE_WHOLE && p[4].disk == 9);
    CHECK(nm_install_places(disk_rows, disk_count, 2 * GB, p, 2) == 2);
    CHECK(nm_install_places(disk_rows, disk_count, 1000 * GB, p, NM_INSTALL_PLACES) == 0);
    CHECK(strcmp(nm_install_content(&disk_rows[2]), "Windows (NTFS)") == 0);
    CHECK(strcmp(nm_install_content(&disk_rows[1]), "loaders (EFI)") == 0);
    CHECK(strcmp(nm_install_content(&disk_rows[4]), "Nomad, loader") == 0);
    CHECK(strcmp(nm_install_content(&disk_rows[5]), "Nomad") == 0);
    char size[16];
    static const struct {
        uint64_t bytes;
        const char *text;
    } sizes[] = {{512 * GB, "512 GB"}, {1800 * GB, "1.8 TB"}, {64 * GB, "64 GB"}, {5500000000, "5.5 GB"},
                 {104857600, "105 MB"}, {0, "0 MB"}, {18 * 1000 * 1000 * GB, "18 PB"}};
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        nm_install_size(size, sizeof size, sizes[i].bytes);
        CHECK(strcmp(size, sizes[i].text) == 0);
    }
}

/* --- An installation ------------------------------------------------------- */

static unsigned char big[4321];

static void fresh(void) {
    for (unsigned i = 0; i < node_count; i++) {
        CHECK(open_handles[i] == 0);
        free(nodes[i].bytes);
    }
    node_count = 0;
    installs = finishes = syncs = calls = 0;
    claimed = false;
    static const char list[] = "nomad-install 1 4330 releases/3\n"
                               "d games\nf 4 games/hack\nd releases\nd releases/3\nd releases/3/binaries\nd state\nd state/auth\nd home\n"
                               "f 4321 releases/3/binaries/nsh\nf 5 releases/3/a file\nf 0 releases/3/empty\n";
    add("/system/install/list", false, list, sizeof list - 1);
    for (size_t i = 0; i < sizeof big; i++)
        big[i] = (unsigned char)(i * 7);
    add("/system/binaries/nsh", false, big, sizeof big);
    add("/games/hack", false, "hack", 4);
    add("/system/a file", false, "hello", 5);
    add("/system/empty", false, nullptr, 0);
    make_pack(pack);
    add("/system/install/boot/kernel.elf", false, "kernel", 6);
    add("/system/install/boot/init.elf", false, "init", 4);
    add("/system/install/boot/boot.pak", false, pack, sizeof pack);
    add("/system/install/boot/BOOTX64.EFI", false, "loader", 6);
}

static bool holds(const char *path, const void *bytes, size_t len) {
    const struct node *n = find(path);
    return n && !n->dir && n->len == len && (len == 0 || memcmp(n->bytes, bytes, len) == 0);
}

static struct nm_install in;
static struct nm_fs_disk_row rows[NM_INSTALL_ROWS];

static uint64_t run(void) {
    struct nm_install_place p[NM_INSTALL_PLACES];
    unsigned count;
    uint64_t status = nm_install_init(&in, &model), last = 0;
    if (status != NM_FS_OK)
        return status;
    if (nm_install_disks(&in, rows, &count) != NM_FS_OK || count != disk_count ||
        nm_install_places(rows, count, nm_install_least(&in), p, NM_INSTALL_PLACES) < 2)
        abort();
    status = nm_install_choose(&in, rows, &p[1], 1);
    CHECK(installs == 0);
    for (int i = 0; status == NM_FS_OK && in.stage != NM_INSTALL_DONE; i++) {
        CHECK(i < 100 && in.done >= last && in.done <= in.total + 20000);
        last = in.done;
        status = nm_install_step(&in);
    }
    return status;
}

static void test_run(void) {
    fresh();
    fill_disks();
    fail_at = 0;
    CHECK(run() == NM_FS_OK);
    CHECK(installs == 1 && finishes == 1 && !claimed);
    CHECK(seen.start == 202 * GB && seen.bytes == 50 * GB && seen.count == 0 && seen.disk[0] == 0xd1);
    CHECK(memcmp(seen.boot_guid, seen.root_guid, 16) != 0 && seen.root_guid[7] >> 4 == 4 && seen.root_guid[8] >> 6 == 2);
    CHECK(holds("/sata0a.5/releases/3/binaries/nsh", big, sizeof big));
    CHECK(holds("/sata0a.5/releases/3/a file", "hello", 5) && holds("/sata0a.5/releases/3/empty", "", 0));
    CHECK(holds("/sata0a.5/games/hack", "hack", 4));
    CHECK(find("/sata0a.5/state/auth") && find("/sata0a.5/home"));
    CHECK(holds("/sata0a.4/nomad/kernel.elf", "kernel", 6) && holds("/sata0a.4/nomad/init.elf", "init", 4));
    CHECK(holds("/sata0a.4/EFI/BOOT/BOOTX64.EFI", "loader", 6));
    CHECK(strcmp(loader_seen_with, "12") == 0); /* the pack was there, both volumes flushed */
    CHECK(holds("/sata0a.4/nomad/boot-entry.req", "nomad-boot-entry 1 first\n", 25));
    /* The firmware's entries for the loaders' partitions that go: a whole
     * disk's, or the replaced Nomad's own. */
    static const struct {
        unsigned place, gone, first;
    } goes[] = {{0, 1, 3}, {1, 0, 0}, {2, 0, 0}, {3, 2, 1}, {4, 0, 0}};
    struct nm_install_place p[NM_INSTALL_PLACES];
    CHECK(nm_install_places(rows, disk_count, nm_install_least(&in), p, NM_INSTALL_PLACES) == 5);
    for (size_t i = 0; i < sizeof goes / sizeof *goes; i++) {
        static struct nm_install other;
        fresh();
        CHECK(nm_install_init(&other, &model) == NM_FS_OK);
        CHECK(nm_install_choose(&other, rows, &p[goes[i].place], 0) == NM_FS_OK);
        CHECK(other.gone_count == goes[i].gone && (goes[i].gone == 0 || other.gone[0][0] == goes[i].first));
        if (goes[i].gone) {
            CHECK(nm_install_step(&other) == NM_FS_OK); /* the place */
            add("/sata0a.4/nomad", true, nullptr, 0);
            other.stage = NM_INSTALL_BOOT;
            other.file = 3; /* all but the loader: the request is next */
            CHECK(nm_install_step(&other) == NM_FS_OK && other.stage == NM_INSTALL_LOADER);
            size_t got;
            uint64_t file;
            char path[sizeof other.volume[0] + 32];
            snprintf(path, sizeof path, "%s/nomad/boot-entry.req", other.volume[0]);
            CHECK(m_open(nullptr, path, &file) == NM_FS_OK);
            char back[256] = {0};
            CHECK(m_read(nullptr, file, 0, back, sizeof back - 1, &got) == NM_FS_OK);
            m_close(nullptr, file);
            CHECK(strncmp(back, "nomad-boot-entry 1 last\ngone ", 29) == 0);
            CHECK(got == 24 + 42 * goes[i].gone && back[got - 1] == '\n');
        }
        nm_install_abandon(&other);
    }
    fresh();
    CHECK(run() == NM_FS_OK);
    char guid[37];
    nm_install_guid_text(guid, seen.root_guid);
    memcpy(pack + GUID_AT, guid, 36);
    CHECK(holds("/sata0a.4/nomad/boot.pak", pack, sizeof pack));
    unsigned all = calls;
    /* Whatever call fails, all is closed and the disk let go. */
    for (unsigned i = 1; i <= all; i++) {
        fresh();
        fail_at = i;
        CHECK(run() != NM_FS_OK);
        fail_at = 0;
        nm_install_abandon(&in);
        CHECK(!claimed || finishes == 0);
        if (i < all)
            CHECK(!claimed && installs == finishes);
    }
    fresh();
}

static void test_list(void) {
    static const char *const bad[] = {
        "", "something\n", "nomad-install 2 5 releases/3\n", "nomad-install 1 x releases/3\n", "nomad-install 1 5 system\n",
        "nomad-install 1 5 releases/3\nf 5 home/file\n", "nomad-install 1 5 releases/3\nf 5 releases/33/file\n",
        "nomad-install 1 5 releases/3\nx\n", "nomad-install 1 5 releases/3\nf releases/3/file\n",
        "nomad-install 1 4 releases/3\nf 4 releases/3/a file\n", /* another size than the file's */
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        fresh();
        free(nodes[0].bytes);
        nodes[0].bytes = nullptr;
        nodes[0].len = 0;
        if (*bad[i])
            put(&nodes[0], 0, bad[i], strlen(bad[i]));
        CHECK(run() != NM_FS_OK && !claimed);
        nm_install_abandon(&in);
    }
    fresh();
    for (unsigned i = 0; i < node_count; i++)
        free(nodes[i].bytes);
}

int main(void) {
    test_pack();
    test_places();
    test_run();
    test_list();
    nm_install_guid_text((char[37]){0}, (uint8_t[16]){0});
    printf("test_install: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
