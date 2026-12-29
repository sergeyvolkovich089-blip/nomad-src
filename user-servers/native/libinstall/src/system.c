/* The engine's calls on Nomad: a session with the installer's plane, one
 * with the files. Target only. */
#include <nomad.h>
#include <nomad/fsc.h>
#include <nomad/fsfile.h>
#include <nomad/install.h>
#include <nomad/nm.h>
#include <string.h>

#define PAGE 4096u
#define OP_FSYNC UINT64_C(158)
/* Above the file client's windows (nomad/fsc.h). */
#define PLANE_VA 0x80000u
#define FRAME_VA 0x90000u

static struct system {
    struct nm_session plane;
    struct nm_fs fs;
    uint64_t va;
} system_;

static uint64_t plane(uint64_t op, uint64_t a, uint64_t b, void *frame, size_t len, uint64_t out[2]) {
    int64_t status = nm_users_call(&system_.plane, op, a, b, frame, len, system_.va + FRAME_VA, out);
    return status < 0 ? NM_FS_E_IO : (uint64_t)status;
}

static uint64_t sys_disks(void *self, uint64_t cursor, struct nm_fs_disk_row *rows, unsigned max, unsigned *count,
                          uint64_t *next) {
    (void)self;
    static uint8_t page[PAGE];
    uint64_t out[2] = {0, 0};
    memset(page, 0, sizeof page);
    uint64_t status = plane(NM_FS_OP_DISKS, cursor, 0, page, sizeof page, out);
    if (status != NM_FS_OK)
        return status;
    *count = 0;
    for (uint64_t i = 0; i < out[0] && *count < max && (i + 1) * NM_FS_DISK_ROW_LEN <= sizeof page; i++)
        if (nm_fs_disk_row_decode(&rows[*count], page + i * NM_FS_DISK_ROW_LEN, NM_FS_DISK_ROW_LEN))
            ++*count;
    *next = out[1];
    return NM_FS_OK;
}

static uint64_t sys_install(void *self, uint64_t media_id, uint64_t flags, const struct nm_fs_install_frame *frame,
                            uint64_t parts[2]) {
    (void)self;
    uint8_t bytes[NM_FS_INSTALL_FRAME_LEN];
    size_t len = nm_fs_install_frame_encode(frame, bytes, sizeof bytes);
    if (len == 0)
        return NM_FS_E_BAD_PATH;
    return plane(NM_FS_OP_INSTALL, media_id, flags, bytes, len, parts);
}

static uint64_t sys_installed(void *self, uint64_t media_id) {
    (void)self;
    uint64_t out[2];
    return plane(NM_FS_OP_INSTALLED, media_id, 0, nullptr, 0, out);
}

static uint64_t sys_open(void *self, const char *path, uint64_t *handle) {
    (void)self;
    return nm_fs_open(&system_.fs, nullptr, path, strlen(path), handle);
}

static uint64_t sys_create(void *self, const char *path, unsigned kind, uint64_t *handle) {
    (void)self;
    struct nm_fs *fs = &system_.fs;
    const char *name = strrchr(path, '/');
    if (!name || !name[1])
        return NM_FS_E_BAD_PATH;
    uint64_t dir, result[2];
    uint64_t status = nm_fs_open(fs, nullptr, name == path ? "/" : path, name == path ? 1 : (size_t)(name - path), &dir);
    if (status != NM_FS_OK)
        return status;
    memcpy(fs->page, name + 1, strlen(name));
    status = nm_fs_request(fs, NM_FS_OP_CREATE, dir, kind, true, result, nullptr);
    nm_fs_close(fs, dir);
    if (status == NM_FS_OK)
        *handle = result[0];
    return status;
}

static uint64_t sys_copy(void *self, uint64_t from, uint64_t to, uint64_t offset, uint64_t *n) {
    (void)self;
    uint64_t result[2];
    uint64_t status = from >> 32 || to >> 32
                          ? NM_FS_E_BAD_HANDLE
                          : nm_fs_request(&system_.fs, NM_FS_OP_COPY, from | to << 32, offset, false, result, nullptr);
    if (status == NM_FS_OK)
        *n = result[0];
    return status;
}

static uint64_t sys_read(void *self, uint64_t handle, uint64_t offset, void *out, size_t len, size_t *n) {
    (void)self;
    *n = 0;
    while (*n < len) {
        size_t got = 0;
        uint64_t status = nm_fs_read_page(&system_.fs, handle, offset + *n, &got);
        if (status != NM_FS_OK)
            return status;
        if (got == 0)
            break;
        if (got > len - *n)
            got = len - *n;
        memcpy((char *)out + *n, system_.fs.page, got);
        *n += got;
    }
    return NM_FS_OK;
}

static uint64_t sys_write(void *self, uint64_t handle, uint64_t offset, const void *bytes, size_t len) {
    (void)self;
    struct nm_fs *fs = &system_.fs;
    for (size_t done = 0; done < len;) {
        uint64_t count = len - done, result[2];
        if (count > PAGE - NM_FS_WRITE_BUF_HEADER)
            count = PAGE - NM_FS_WRITE_BUF_HEADER;
        memcpy(fs->page, &count, sizeof count);
        memcpy(fs->page + NM_FS_WRITE_BUF_HEADER, (const char *)bytes + done, (size_t)count);
        uint64_t status = nm_fs_request(fs, NM_FS_OP_WRITE_BUF, handle, offset + done, true, result, nullptr);
        if (status != NM_FS_OK)
            return status;
        if (result[0] == 0 || result[0] > count)
            return NM_FS_E_IO;
        done += (size_t)result[0];
    }
    return NM_FS_OK;
}

static uint64_t sys_sync(void *self, uint64_t handle) {
    (void)self;
    return nm_fs_request(&system_.fs, OP_FSYNC, handle, 0, false, nullptr, nullptr);
}

static void sys_close(void *self, uint64_t handle) {
    (void)self;
    nm_fs_close(&system_.fs, handle);
}

static int sys_random(void *self, void *out, size_t len) {
    (void)self;
    return nomad_random(out, len) == (int64_t)len ? 0 : -1;
}

int nm_install_system(struct nm_install_io *io, uint64_t va) {
    const struct nm_entry *door = nullptr;
    for (unsigned i = 0; (door = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++)
        if (door->badge >> 48 == NM_FS_INSTALL_USER_TAG)
            break;
    system_.va = va;
    if (!door || nm_session_open(&system_.plane, door->handle, va + PLANE_VA) != 0)
        return -1;
    if (nm_fs_connect(&system_.fs, va) != 0) {
        nm_session_close(&system_.plane);
        return -1;
    }
    *io = (struct nm_install_io){
        .disks = sys_disks,
        .install = sys_install,
        .installed = sys_installed,
        .open = sys_open,
        .create = sys_create,
        .copy = sys_copy,
        .read = sys_read,
        .write = sys_write,
        .sync = sys_sync,
        .close = sys_close,
        .random = sys_random,
    };
    return 0;
}

void nm_install_system_close(struct nm_install_io *io) {
    nm_fs_disconnect(&system_.fs);
    nm_session_close(&system_.plane);
    *io = (struct nm_install_io){0};
}
