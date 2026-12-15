/* nomad/fsc.h: a native program's file client (from utils/files.c). */
#include <nomad.h>
#include <nomad/fsc.h>
#include <nomad/fsfile.h>
#include <nomad/nm.h>
#include <nomad/proto/fs.h>
#include <nomad/ring.h>
#include <string.h>

#define PAGE 4096u
#define SCRATCH_VA(fs) ((fs)->va + 0x10000)
#define READ_VA(fs) ((fs)->va + 0x20000)
#define DATA_VA(fs) ((fs)->va + 0x40000)
#define DATA_BYTES ((size_t)NM_FS_DATA_MAX_PAGES * PAGE)

int nm_fs_connect(struct nm_fs *fs, uint64_t va) {
    const struct nm_entry *entry;
    for (unsigned i = 0; (entry = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++) {
        if ((uint32_t)entry->badge == NM_FS_SERVICE_BRAND)
            break;
    }
    if (!entry)
        return -1;
    return nm_fs_connect_door(fs, entry->handle, va);
}

int nm_fs_connect_door(struct nm_fs *fs, uint64_t door, uint64_t va) {
    if (door == 0 || door == NM_VOID_CAP)
        return -1;
    fs->va = va;
    int64_t frame = nm_frame_alloc(0);
    if (frame < 0)
        return -1;
    if (nm_map((uint64_t)frame, 1, SCRATCH_VA(fs), NOMAD_MAP_CACHE_DEFAULT) >= 0) {
        if (nm_session_open(&fs->session, door, va) == 0) {
            fs->frame = (uint64_t)frame;
            fs->page = (unsigned char *)(uintptr_t)SCRATCH_VA(fs);
            fs->data_len = 0;
            return 0;
        }
        nm_unmap(SCRATCH_VA(fs), PAGE);
    }
    nomad_cap_destroy_owned((uint64_t)frame);
    return -1;
}

void nm_fs_disconnect(struct nm_fs *fs) {
    nm_session_close(&fs->session);
    nm_unmap(SCRATCH_VA(fs), PAGE);
    nomad_cap_destroy_owned(fs->frame);
    if (fs->data_len) {
        nm_unmap(DATA_VA(fs), DATA_BYTES);
        nomad_cap_destroy_owned(fs->data_frame);
    }
}

uint64_t nm_fs_request_with(struct nm_fs *fs, uint64_t op, uint64_t a, uint64_t b, uint64_t frame_cap,
                            uint64_t result[2], uint64_t *read_window) {
    uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    bool frame = frame_cap != NM_VOID_CAP;
    if (read_window)
        *read_window = NM_VOID_CAP;
    if (frame) {
        int64_t ref = nomad_cap_mint(frame_cap, NOMAD_CAP_OWNED,
                                     NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
        if (ref < 0)
            return NM_FS_E_IO;
        caps[0] = (uint64_t)ref;
    }
    const uint64_t data[4] = {op, fs->session.seq, a, b};
    uint64_t reply[4], cap = NM_VOID_CAP;
    int rc = nm_session_call(&fs->session, data, caps, nullptr, reply, read_window ? &cap : nullptr);
    if (rc != 0 && frame)
        nomad_cap_destroy(caps[0]);

    uint64_t status = rc == 0 && reply[0] == data[1] ? reply[1] : NM_FS_E_IO;
    if (status == NM_FS_OK) {
        if (result) {
            result[0] = reply[2];
            result[1] = reply[3];
        }
        if (read_window)
            *read_window = cap;
    } else if (cap != NM_VOID_CAP) {
        nomad_cap_destroy(cap);
    }
    return status;
}

uint64_t nm_fs_request(struct nm_fs *fs, uint64_t op, uint64_t a, uint64_t b, bool frame, uint64_t result[2],
                       uint64_t *read_window) {
    return nm_fs_request_with(fs, op, a, b, frame ? fs->frame : NM_VOID_CAP, result, read_window);
}

/* Binds a 64 KiB data area: file bytes then move a whole area per call
 * with no cap mint, server map or TLB shootdown each. Refused — the
 * page-per-call path stays. */
void nm_fs_bind_data(struct nm_fs *fs) {
    fs->data_len = 0;
    unsigned order = 0;
    while ((1u << order) < NM_FS_DATA_MAX_PAGES)
        order++;
    int64_t frame = nm_frame_alloc(order);
    if (frame < 0)
        return;
    if (nm_map((uint64_t)frame, 1, DATA_VA(fs), NOMAD_MAP_CACHE_DEFAULT) < 0) {
        nomad_cap_destroy_owned((uint64_t)frame);
        return;
    }
    uint64_t result[2];
    if (nm_fs_request_with(fs, NM_FS_OP_BIND_DATA, 0, 0, (uint64_t)frame, result, nullptr) != NM_FS_OK ||
        result[0] == 0) {
        nm_unmap(DATA_VA(fs), DATA_BYTES);
        nomad_cap_destroy_owned((uint64_t)frame);
        return;
    }
    fs->data_frame = (uint64_t)frame;
    fs->data = (unsigned char *)(uintptr_t)DATA_VA(fs);
    fs->data_len = result[0] < DATA_BYTES ? (size_t)result[0] : DATA_BYTES;
}

void nm_fs_close(struct nm_fs *fs, uint64_t handle) {
    (void)nm_fs_request(fs, NM_FS_OP_CLOSE, handle, 0, false, nullptr, nullptr);
}

/* SETATTR's record: mode, uid, gid (each u64, all-ones: unchanged). */
#define ATTR_UNSET UINT64_MAX
#define OP_SETATTR UINT64_C(164)

uint64_t nm_fs_mkdir(struct nm_fs *fs, const char *dir, const char *name, unsigned mode) {
    size_t n = strlen(name);
    if (n == 0 || n >= PAGE || strchr(name, '/'))
        return NM_FS_E_BAD_PATH;
    uint64_t parent, result[2];
    uint64_t status = nm_fs_open(fs, nullptr, dir, strlen(dir), &parent);
    if (status != NM_FS_OK)
        return status;
    memcpy(fs->page, name, n + 1);
    status = nm_fs_request(fs, NM_FS_OP_CREATE, parent, NM_FS_KIND_DIR, true, result, nullptr);
    nm_fs_close(fs, parent);
    if (status != NM_FS_OK)
        return status;
    /* Born 0777; the mode narrows it (an older server ignores it). */
    const uint64_t attrs[3] = {mode & 07777u, ATTR_UNSET, ATTR_UNSET};
    memcpy(fs->page, attrs, sizeof attrs);
    (void)nm_fs_request(fs, OP_SETATTR, result[0], 0, true, nullptr, nullptr);
    nm_fs_close(fs, result[0]);
    return NM_FS_OK;
}

/* Folds ".", ".." and repeated '/' of an absolute path in place; ".."
 * at the root stays at the root. */
void nm_fs_normalize(char *path) {
    /* `out` ends the result so far (empty: `out == path`); every write
     * lands at or before the separator `in` has already passed, so the
     * terminator is never overwritten before it is read (2026-12-09: a
     * trailing '/' landed on the NUL and the walk read on into the
     * page's stale bytes — "/tmp/d" reached the server as
     * "/tmp/d/me=..."). */
    char *out = path;
    const char *in = path + 1;
    while (*in) {
        const char *end = strchr(in, '/');
        size_t n = end ? (size_t)(end - in) : strlen(in);
        const char *next = in + n + (end ? 1 : 0);
        if (n == 0 || (n == 1 && in[0] == '.')) {
            /* nothing */
        } else if (n == 2 && in[0] == '.' && in[1] == '.') {
            while (out > path && *--out != '/') {
            }
        } else {
            memmove(out + 1, in, n);
            *out = '/';
            out += 1 + n;
        }
        in = next;
    }
    if (out == path)
        *out++ = '/';
    *out = '\0';
}

uint64_t nm_fs_open(struct nm_fs *fs, const char *wd, const char *path, size_t len, uint64_t *handle) {
    if (len == 0)
        return NM_FS_E_BAD_PATH;
    if (path[0] == '/' || !wd || wd[0] != '/')
        wd = "";
    size_t wd_len = strlen(wd);
    if (wd_len + 1 + len >= PAGE)
        return NM_FS_E_NAME_TOO_LONG;
    char *page = (char *)fs->page;
    memcpy(page, wd, wd_len);
    size_t at = wd_len;
    if (path[0] != '/')
        page[at++] = '/';
    memcpy(page + at, path, len);
    page[at + len] = '\0';
    nm_fs_normalize(page);
    uint64_t result[2];
    uint64_t status = nm_fs_request(fs, NM_FS_OP_OPEN_BUF, 0, 0, true, result, nullptr);
    if (status == NM_FS_OK)
        *handle = result[0];
    return status;
}

uint64_t nm_fs_kind(struct nm_fs *fs, uint64_t handle, unsigned *kind) {
    uint64_t result[2];
    uint64_t status = nm_fs_request(fs, NM_FS_OP_STAT, handle, 0, true, result, nullptr);
    if (status != NM_FS_OK)
        return status;
    if (result[0] < NM_FS_STAT_FIXED || result[0] > PAGE || fs->page[NM_FS_STAT_KIND_OFFSET] > NM_FS_KIND_SYMLINK)
        return NM_FS_E_IO;
    *kind = fs->page[NM_FS_STAT_KIND_OFFSET];
    return NM_FS_OK;
}

uint64_t nm_fs_read_page(struct nm_fs *fs, uint64_t handle, uint64_t offset, size_t *len) {
    uint64_t result[2], window;
    uint64_t status = nm_fs_request(fs, NM_FS_OP_READ, handle, offset, true, result, &window);
    if (status != NM_FS_OK)
        return status;
    if (result[0] > PAGE)
        status = NM_FS_E_IO;
    if (window != NM_VOID_CAP) {
        if (status == NM_FS_OK && result[0] > 0) {
            const struct nm_entry *as = nm_tranche_find(NM_ROLE_SELF_AS, 0, 0);
            if (!as || nomad_mem_map(window, NOMAD_CAP_REF, as->handle, NOMAD_CAP_REF, READ_VA(fs),
                                     NOMAD_RIGHT_READ) < 0) {
                status = NM_FS_E_IO;
            } else {
                memcpy(fs->page, (const void *)(uintptr_t)READ_VA(fs), (size_t)result[0]);
                nm_unmap(READ_VA(fs), PAGE);
            }
        }
        nomad_cap_destroy(window);
    }
    if (status == NM_FS_OK)
        *len = (size_t)result[0];
    return status;
}
