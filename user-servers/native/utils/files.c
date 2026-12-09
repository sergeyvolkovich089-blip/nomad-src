#include "utils.h"

#include <nomad.h>
#include <nomad/fsfile.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/proto/fs.h>
#include <nomad/ring.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PAGE 4096u
#define FS_RING_VA UINT64_C(0x620000000000)
#define FS_SCRATCH_VA (FS_RING_VA + 0x10000)
#define FS_READ_VA (FS_RING_VA + 0x20000)
#define FS_DATA_VA (FS_RING_VA + 0x40000)
#define FS_DATA_BYTES ((size_t)NM_FS_DATA_MAX_PAGES * PAGE)

struct fs {
    struct nm_session session;
    uint64_t frame;
    unsigned char *page;
    /* The bound data area (NM_FS_OP_BIND_DATA): 0 bytes — none (an
     * older server), and file bytes ride the scratch page per call. */
    uint64_t data_frame;
    unsigned char *data;
    size_t data_len;
};

struct path_parts {
    size_t parent_len;
    const char *name;
};

static const char *status_text(uint64_t status) {
    switch (status) {
    case NM_FS_E_NOT_FOUND: return "not found";
    case NM_FS_E_NAME_TOO_LONG: return "name too long";
    case NM_FS_E_BAD_PATH: return "invalid path";
    case NM_FS_E_EXISTS: return "already exists";
    case NM_FS_E_NOT_DIR: return "not a directory";
    case NM_FS_E_NOT_FILE: return "not a regular file";
    case NM_FS_E_DIR_NOT_EMPTY: return "directory not empty";
    case NM_FS_E_PERM: return "permission denied";
    case NM_FS_E_READ_ONLY: return "read-only filesystem";
    case NM_FS_E_UNSUPPORTED: return "operation unsupported";
    case NM_FS_E_NOSPC: return "no space left";
    case NM_FS_E_BUSY: return "filesystem busy";
    case NM_FS_E_BOUNDS: return "invalid offset or transfer size";
    default: return "filesystem I/O error";
    }
}

static int report(struct pad *out, const char *cmd, const char *path, uint64_t status) {
    if (status == NM_FS_OK)
        return 0;
    pad_text(out, PAD_ERROR, "%s: %s: %s", cmd, path, status_text(status));
    return 1;
}

static int usage(struct pad *out, const char *syntax) {
    pad_text(out, PAD_ERROR, "usage: %s", syntax);
    return 2;
}

static uint64_t le64(const void *p) {
    uint64_t value;
    /* The native target is little-endian. The field may be unaligned. */
    memcpy(&value, p, sizeof value);
    return value;
}

static int fs_connect(struct fs *fs, struct pad *out, const char *cmd) {
    const struct nm_entry *entry;
    for (unsigned i = 0; (entry = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++) {
        if ((uint32_t)entry->badge == NM_FS_SERVICE_BRAND)
            break;
    }
    if (!entry) {
        pad_text(out, PAD_ERROR, "%s: filesystem capability unavailable", cmd);
        return 1;
    }

    int64_t frame = nm_frame_alloc(0);
    if (frame >= 0) {
        if (nm_map((uint64_t)frame, 1, FS_SCRATCH_VA, NOMAD_MAP_CACHE_DEFAULT) >= 0) {
            if (nm_session_open(&fs->session, entry->handle, FS_RING_VA) == 0) {
                fs->frame = (uint64_t)frame;
                fs->page = (unsigned char *)(uintptr_t)FS_SCRATCH_VA;
                fs->data_len = 0;
                return 0;
            }
            nm_unmap(FS_SCRATCH_VA, PAGE);
        }
        nomad_cap_destroy_owned((uint64_t)frame);
    }
    pad_text(out, PAD_ERROR, "%s: cannot connect to filesystem", cmd);
    return 1;
}

static void fs_disconnect(struct fs *fs) {
    nm_session_close(&fs->session);
    nm_unmap(FS_SCRATCH_VA, PAGE);
    nomad_cap_destroy_owned(fs->frame);
    if (fs->data_len) {
        nm_unmap(FS_DATA_VA, FS_DATA_BYTES);
        nomad_cap_destroy_owned(fs->data_frame);
    }
}

static uint64_t request_with(struct fs *fs, uint64_t op, uint64_t a, uint64_t b, uint64_t frame_cap,
                             uint64_t result[2], uint64_t *read_window) {
    uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    bool frame = frame_cap != NM_VOID_CAP;
    if (read_window)
        *read_window = NM_VOID_CAP;
    if (frame) {
        int64_t ref = nomad_cap_mint(frame_cap, NOMAD_CAP_OWNED,
                                     NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP |
                                         NOMAD_RIGHT_TRANSFER,
                                     0);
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

static uint64_t request(struct fs *fs, uint64_t op, uint64_t a, uint64_t b, bool frame,
                        uint64_t result[2], uint64_t *read_window) {
    return request_with(fs, op, a, b, frame ? fs->frame : NM_VOID_CAP, result, read_window);
}

/* Binds a 64 KiB data area: file bytes then move a whole area per call
 * with no cap mint, server map or TLB shootdown each. Refused — the
 * page-per-call path stays. */
static void bind_data(struct fs *fs) {
    fs->data_len = 0;
    unsigned order = 0;
    while ((1u << order) < NM_FS_DATA_MAX_PAGES)
        order++;
    int64_t frame = nm_frame_alloc(order);
    if (frame < 0)
        return;
    if (nm_map((uint64_t)frame, 1, FS_DATA_VA, NOMAD_MAP_CACHE_DEFAULT) < 0) {
        nomad_cap_destroy_owned((uint64_t)frame);
        return;
    }
    uint64_t result[2];
    if (request_with(fs, NM_FS_OP_BIND_DATA, 0, 0, (uint64_t)frame, result, nullptr) != NM_FS_OK ||
        result[0] == 0) {
        nm_unmap(FS_DATA_VA, FS_DATA_BYTES);
        nomad_cap_destroy_owned((uint64_t)frame);
        return;
    }
    fs->data_frame = (uint64_t)frame;
    fs->data = (unsigned char *)(uintptr_t)FS_DATA_VA;
    fs->data_len = result[0] < FS_DATA_BYTES ? (size_t)result[0] : FS_DATA_BYTES;
}

static void close_file(struct fs *fs, uint64_t handle) {
    (void)request(fs, NM_FS_OP_CLOSE, handle, 0, false, nullptr, nullptr);
}

/* Folds ".", ".." and repeated '/' of an absolute path in place; ".."
 * at the root stays at the root. */
static void normalize(char *path) {
    char *out = path + 1;
    const char *in = path + 1;
    while (*in) {
        const char *end = strchr(in, '/');
        size_t n = end ? (size_t)(end - in) : strlen(in);
        if (n == 0 || (n == 1 && in[0] == '.')) {
            /* nothing */
        } else if (n == 2 && in[0] == '.' && in[1] == '.') {
            if (out > path + 1) {
                out--; /* the '/' after the last kept segment */
                while (out > path + 1 && out[-1] != '/')
                    out--;
            }
        } else {
            memmove(out, in, n);
            out += n;
            *out++ = '/';
        }
        in += n + (end ? 1 : 0);
    }
    if (out > path + 1)
        out--; /* no trailing '/' */
    *out = '\0';
}

/* Paths start at the session root. A relative path is taken from the
 * working directory the launcher passed in PWD (the root without one). */
static uint64_t open_file(struct fs *fs, const char *path, size_t len, uint64_t *handle) {
    if (len == 0)
        return NM_FS_E_BAD_PATH;
    const char *wd = path[0] == '/' ? "" : getenv("PWD");
    if (!wd || wd[0] != '/')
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
    normalize(page);
    uint64_t result[2];
    uint64_t status = request(fs, NM_FS_OP_OPEN_BUF, 0, 0, true, result, nullptr);
    if (status == NM_FS_OK)
        *handle = result[0];
    return status;
}

static uint64_t open_path(struct fs *fs, const char *path, uint64_t *handle) {
    return open_file(fs, path, strlen(path), handle);
}

static bool valid_name(const char *name) {
    return name[0] && strlen(name) <= NM_FS_NAME_MAX && !strchr(name, '/') &&
           strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}

static uint64_t split_path(const char *path, struct path_parts *parts) {
    const char *slash = strrchr(path, '/');
    *parts = (struct path_parts){.parent_len = slash ? (size_t)(slash + 1 - path) : 0,
                                .name = slash ? slash + 1 : path};
    return valid_name(parts->name) ? NM_FS_OK : NM_FS_E_BAD_PATH;
}

static uint64_t open_parent(struct fs *fs, const char *path, struct path_parts parts, uint64_t *handle) {
    return parts.parent_len ? open_file(fs, path, parts.parent_len, handle) : open_path(fs, ".", handle);
}

static uint64_t create(struct fs *fs, const char *path, unsigned kind, uint64_t *handle) {
    struct path_parts parts;
    uint64_t status = split_path(path, &parts);
    uint64_t parent;
    if (status == NM_FS_OK)
        status = open_parent(fs, path, parts, &parent);
    if (status != NM_FS_OK)
        return status;

    strcpy((char *)fs->page, parts.name);
    uint64_t result[2];
    status = request(fs, NM_FS_OP_CREATE, parent, kind, true, result, nullptr);
    close_file(fs, parent);
    if (status == NM_FS_OK)
        *handle = result[0];
    return status;
}

static uint64_t file_kind(struct fs *fs, uint64_t handle, unsigned *kind) {
    uint64_t result[2];
    uint64_t status = request(fs, NM_FS_OP_STAT, handle, 0, true, result, nullptr);
    if (status != NM_FS_OK)
        return status;
    if (result[0] < NM_FS_STAT_FIXED || result[0] > PAGE || fs->page[NM_FS_STAT_KIND_OFFSET] > NM_FS_KIND_SYMLINK)
        return NM_FS_E_IO;
    *kind = fs->page[NM_FS_STAT_KIND_OFFSET];
    return NM_FS_OK;
}

static uint64_t read_page(struct fs *fs, uint64_t handle, uint64_t offset, size_t *len) {
    uint64_t result[2], window;
    uint64_t status = request(fs, NM_FS_OP_READ, handle, offset, true, result, &window);
    if (status != NM_FS_OK)
        return status;
    if (result[0] > PAGE)
        status = NM_FS_E_IO;
    if (window != NM_VOID_CAP) {
        if (status == NM_FS_OK && result[0] > 0) {
            const struct nm_entry *as = nm_tranche_find(NM_ROLE_SELF_AS, 0, 0);
            if (!as || nomad_mem_map(window, NOMAD_CAP_REF, as->handle, NOMAD_CAP_REF,
                                     FS_READ_VA, NOMAD_RIGHT_READ) < 0) {
                status = NM_FS_E_IO;
            } else {
                memcpy(fs->page, (const void *)(uintptr_t)FS_READ_VA, (size_t)result[0]);
                nm_unmap(FS_READ_VA, PAGE);
            }
        }
        nomad_cap_destroy(window);
    }
    if (status == NM_FS_OK)
        *len = (size_t)result[0];
    return status;
}

static uint64_t list_page(struct pad *out, const unsigned char *page, size_t len) {
    static const char *const kinds[] = {"file", "dir", "link"};
    while (len) {
        if (len <= NM_FS_STAT_FIXED)
            return NM_FS_E_IO;
        unsigned kind = page[NM_FS_STAT_KIND_OFFSET];
        const unsigned char *name = page + NM_FS_STAT_FIXED;
        size_t tail = len - NM_FS_STAT_FIXED;
        const unsigned char *end = memchr(name, 0, tail < NM_FS_NAME_MAX + 1 ? tail : NM_FS_NAME_MAX + 1);
        if (!end || end == name || kind > NM_FS_KIND_SYMLINK)
            return NM_FS_E_IO;
        size_t row_len = NM_FS_STAT_FIXED + (((size_t)(end - name) + 8) & ~(size_t)7);
        if (row_len > len)
            return NM_FS_E_IO;
        char size[24];
        snprintf(size, sizeof size, "%llu", (unsigned long long)le64(page + NM_FS_STAT_SIZE_OFFSET));
        if (pad_table_row(out, (const char *[]){(const char *)name, kinds[kind], size}) != 0)
            return NM_FS_E_IO;
        page += row_len;
        len -= row_len;
    }
    return NM_FS_OK;
}

int ld(struct pad *out, int argc, char **argv) {
    if (argc > 1)
        return usage(out, "ld [directory]");
    const char *path = argc == 1 ? argv[0] : ".";
    struct fs fs;
    if (fs_connect(&fs, out, "ld") != 0)
        return 1;
    uint64_t dir;
    uint64_t status = open_path(&fs, path, &dir);
    if (status == NM_FS_OK) {
        if (pad_table_begin(out, 3, (const char *[]){"NAME", "TYPE", "SIZE"}) != 0) {
            status = NM_FS_E_IO;
        } else {
            pad_table_align(out, 2, PAD_RIGHT);
            uint64_t cookie = 0;
            while (status == NM_FS_OK && cookie != NM_FS_READDIR_END) {
                uint64_t result[2];
                status = request(&fs, NM_FS_OP_READDIR, dir, cookie, true, result, nullptr);
                if (status != NM_FS_OK)
                    break;
                if (result[0] > PAGE ||
                    (result[1] != NM_FS_READDIR_END && (result[0] == 0 || result[1] == cookie))) {
                    status = NM_FS_E_IO;
                    break;
                }
                status = list_page(out, fs.page, (size_t)result[0]);
                cookie = result[1];
            }
            if (pad_table_end(out) != 0 && status == NM_FS_OK)
                status = NM_FS_E_IO;
        }
        close_file(&fs, dir);
    }
    fs_disconnect(&fs);
    return report(out, "ld", path, status);
}

static uint64_t show_text(struct pad *out, struct fs *fs, uint64_t file) {
    char line[1028];
    size_t used = 0;
    uint64_t offset = 0;
    for (;;) {
        size_t len;
        uint64_t status = read_page(fs, file, offset, &len);
        if (status != NM_FS_OK)
            return status;
        if (len == 0)
            break;

        for (size_t i = 0; i < len; i++) {
            unsigned char ch = fs->page[i];
            if (ch == '\n') {
                if (used && line[used - 1] == '\r')
                    used--;
                pad_text(out, PAD_NORMAL, "%.*s", (int)used, line);
                used = 0;
                continue;
            }
            /* Keep UTF-8 continuation bytes with the end of a long record. */
            if (used == sizeof line || (used >= 1024 && (ch & 0xc0) != 0x80)) {
                pad_text(out, PAD_NORMAL, "%.*s", (int)used, line);
                used = 0;
            }
            line[used++] = ch ? (char)ch : ' ';
        }
        if (offset > UINT64_MAX - len)
            return NM_FS_E_IO;
        offset += len;
    }
    if (used)
        pad_text(out, PAD_NORMAL, "%.*s", (int)used, line);
    return NM_FS_OK;
}

int catf(struct pad *out, int argc, char **argv) {
    if (argc != 1)
        return usage(out, "catf file");
    struct fs fs;
    if (fs_connect(&fs, out, "catf") != 0)
        return 1;
    uint64_t file;
    uint64_t status = open_path(&fs, argv[0], &file);
    if (status == NM_FS_OK) {
        unsigned kind;
        status = file_kind(&fs, file, &kind);
        if (status == NM_FS_OK)
            status = kind == NM_FS_KIND_FILE ? show_text(out, &fs, file) : NM_FS_E_NOT_FILE;
        close_file(&fs, file);
    }
    fs_disconnect(&fs);
    return report(out, "catf", argv[0], status);
}

/* The data-area copy: a whole area per READ_DATA and WRITE_DATA. */
static uint64_t copy_file_data(struct fs *fs, uint64_t from, uint64_t to, bool *writing) {
    uint64_t offset = 0;
    if (from >> 32 || to >> 32)
        return NM_FS_E_IO;
    for (;;) {
        uint64_t result[2];
        *writing = false;
        uint64_t word = from | (uint64_t)fs->data_len << 32;
        uint64_t status = request(fs, NM_FS_OP_READ_DATA, word, offset, false, result, nullptr);
        if (status != NM_FS_OK || result[0] == 0)
            return status;
        if (result[0] > fs->data_len)
            return NM_FS_E_IO;
        size_t left = (size_t)result[0];
        *writing = true;
        while (left) {
            word = to | (uint64_t)left << 32;
            status = request(fs, NM_FS_OP_WRITE_DATA, word, offset, false, result, nullptr);
            if (status != NM_FS_OK)
                return status;
            uint64_t written = result[0];
            if (written == 0 || written > left || offset > UINT64_MAX - written)
                return NM_FS_E_IO;
            offset += written;
            left -= (size_t)written;
            if (left)
                memmove(fs->data, fs->data + written, left);
        }
    }
}

/* The server-side copy: the bytes never leave srv-fs. NM_FS_E_BAD_OPCODE
 * on the first call — an older server; the caller falls back. */
static uint64_t copy_file_server(struct fs *fs, uint64_t from, uint64_t to, bool *writing) {
    uint64_t offset = 0;
    *writing = true;
    if (from >> 32 || to >> 32)
        return NM_FS_E_BAD_OPCODE;
    for (;;) {
        uint64_t result[2];
        uint64_t status = request(fs, NM_FS_OP_COPY, from | to << 32, offset, false, result, nullptr);
        if (status != NM_FS_OK)
            return status;
        if (result[0] == 0)
            return NM_FS_OK;
        if (offset > UINT64_MAX - result[0])
            return NM_FS_E_IO;
        offset += result[0];
    }
}

static uint64_t copy_file(struct fs *fs, uint64_t from, uint64_t to, bool *writing) {
    uint64_t status = copy_file_server(fs, from, to, writing);
    if (status != NM_FS_E_BAD_OPCODE)
        return status;
    bind_data(fs);
    if (fs->data_len)
        return copy_file_data(fs, from, to, writing);
    uint64_t offset = 0;
    for (;;) {
        size_t len;
        *writing = false;
        uint64_t status = read_page(fs, from, offset, &len);
        if (status != NM_FS_OK || len == 0)
            return status;

        *writing = true;
        if (len > PAGE - NM_FS_WRITE_BUF_HEADER)
            len = PAGE - NM_FS_WRITE_BUF_HEADER;
        memmove(fs->page + NM_FS_WRITE_BUF_HEADER, fs->page, len);
        while (len) {
            uint64_t count = len, result[2];
            memcpy(fs->page, &count, sizeof count);
            status = request(fs, NM_FS_OP_WRITE_BUF, to, offset, true, result, nullptr);
            if (status != NM_FS_OK)
                return status;
            uint64_t written = result[0];
            if (written == 0 || written > len || offset > UINT64_MAX - written)
                return NM_FS_E_IO;
            offset += written;
            len -= (size_t)written;
            memmove(fs->page + NM_FS_WRITE_BUF_HEADER, fs->page + NM_FS_WRITE_BUF_HEADER + (size_t)written, len);
        }
    }
}

int cpf(struct pad *out, int argc, char **argv) {
    if (argc != 2)
        return usage(out, "cpf source destination");
    struct fs fs;
    if (fs_connect(&fs, out, "cpf") != 0)
        return 1;
    const char *failed_path = argv[0];
    uint64_t from, to;
    uint64_t status = open_path(&fs, argv[0], &from);
    if (status == NM_FS_OK) {
        unsigned kind;
        status = file_kind(&fs, from, &kind);
        if (status == NM_FS_OK && kind != NM_FS_KIND_FILE)
            status = NM_FS_E_NOT_FILE;
        if (status == NM_FS_OK) {
            failed_path = argv[1];
            status = create(&fs, argv[1], NM_FS_KIND_FILE, &to);
            if (status == NM_FS_OK) {
                bool writing;
                status = copy_file(&fs, from, to, &writing);
                failed_path = argv[writing ? 1 : 0];
                if (status == NM_FS_OK) {
                    close_file(&fs, to);
                } else {
                    uint64_t cleanup = request(&fs, NM_FS_OP_REMOVE, to, 0, false, nullptr, nullptr);
                    if (cleanup != NM_FS_OK) {
                        close_file(&fs, to);
                        pad_text(out, PAD_ERROR, "cpf: %s: incomplete copy could not be removed", argv[1]);
                    }
                }
            }
        }
        close_file(&fs, from);
    }
    fs_disconnect(&fs);
    return report(out, "cpf", failed_path, status);
}

int crd(struct pad *out, int argc, char **argv) {
    if (argc != 1)
        return usage(out, "crd directory");
    struct fs fs;
    if (fs_connect(&fs, out, "crd") != 0)
        return 1;
    uint64_t dir;
    uint64_t status = create(&fs, argv[0], NM_FS_KIND_DIR, &dir);
    if (status == NM_FS_OK)
        close_file(&fs, dir);
    fs_disconnect(&fs);
    return report(out, "crd", argv[0], status);
}

int dlf(struct pad *out, int argc, char **argv) {
    if (argc != 1)
        return usage(out, "dlf file");
    struct fs fs;
    if (fs_connect(&fs, out, "dlf") != 0)
        return 1;
    uint64_t file;
    uint64_t status = open_path(&fs, argv[0], &file);
    if (status == NM_FS_OK) {
        unsigned kind;
        status = file_kind(&fs, file, &kind);
        if (status == NM_FS_OK && kind == NM_FS_KIND_DIR)
            status = NM_FS_E_NOT_FILE;
        if (status == NM_FS_OK)
            status = request(&fs, NM_FS_OP_REMOVE, file, 0, false, nullptr, nullptr);
        if (status != NM_FS_OK)
            close_file(&fs, file);
    }
    fs_disconnect(&fs);
    return report(out, "dlf", argv[0], status);
}

static int rename_path(struct pad *out, const char *cmd, const char *old_path, const char *new_path, bool same_dir) {
    struct path_parts old, new;
    uint64_t status = split_path(old_path, &old);
    if (status != NM_FS_OK)
        return report(out, cmd, old_path, status);
    if (same_dir) {
        new = (struct path_parts){.parent_len = old.parent_len, .name = new_path};
        status = valid_name(new.name) ? NM_FS_OK : NM_FS_E_BAD_PATH;
    } else {
        status = split_path(new_path, &new);
    }
    if (status != NM_FS_OK)
        return report(out, cmd, new_path, status);

    struct fs fs;
    if (fs_connect(&fs, out, cmd) != 0)
        return 1;
    uint64_t from, to;
    status = open_parent(&fs, old_path, old, &from);
    const char *failed_path = old_path;
    if (status == NM_FS_OK) {
        to = from;
        failed_path = new_path;
        if (!same_dir)
            status = open_parent(&fs, new_path, new, &to);
        if (status == NM_FS_OK) {
            strcpy((char *)fs.page, old.name);
            strcpy((char *)fs.page + strlen(old.name) + 1, new.name);
            status = request(&fs, NM_FS_OP_RENAME, from, to, true, nullptr, nullptr);
            if (status == NM_FS_E_NOT_FOUND)
                failed_path = old_path;
            if (!same_dir)
                close_file(&fs, to);
        }
        close_file(&fs, from);
    }
    fs_disconnect(&fs);
    return report(out, cmd, failed_path, status);
}

int mvf(struct pad *out, int argc, char **argv) {
    return argc == 2 ? rename_path(out, "mvf", argv[0], argv[1], false) : usage(out, "mvf source destination");
}

int chn(struct pad *out, int argc, char **argv) {
    return argc == 2 ? rename_path(out, "chn", argv[0], argv[1], true) : usage(out, "chn path new-name");
}

int lvolfs(struct pad *out, int argc, char **argv) {
    if (argc > 1)
        return usage(out, "lvolfs [path]");
    const char *path = argc == 1 ? argv[0] : ".";
    struct fs fs;
    if (fs_connect(&fs, out, "lvolfs") != 0)
        return 1;
    uint64_t handle;
    uint64_t status = open_path(&fs, path, &handle);
    if (status == NM_FS_OK) {
        uint64_t result[2];
        status = request(&fs, NM_FS_OP_STATVFS, handle, 0, true, result, nullptr);
        if (status == NM_FS_OK) {
            if (result[0] != NM_FS_STATVFS_FIXED) {
                status = NM_FS_E_IO;
            } else {
                unsigned long long block_size = le64(fs.page), blocks = le64(fs.page + 8);
                unsigned long long free_blocks = le64(fs.page + 16), nodes = le64(fs.page + 24);
                unsigned long long free_nodes = le64(fs.page + 32);
                pad_text(out, PAD_NORMAL, "%s: %llu bytes per block", path, block_size);
                if (blocks || free_blocks)
                    pad_text(out, PAD_NORMAL, "Blocks: %llu free of %llu", free_blocks, blocks);
                else
                    pad_text(out, PAD_NORMAL, "Blocks: unaccounted");
                if (nodes || free_nodes)
                    pad_text(out, PAD_NORMAL, "Objects: %llu free of %llu", free_nodes, nodes);
                else
                    pad_text(out, PAD_NORMAL, "Objects: unaccounted");
            }
        }
        close_file(&fs, handle);
    }
    fs_disconnect(&fs);
    return report(out, "lvolfs", path, status);
}
