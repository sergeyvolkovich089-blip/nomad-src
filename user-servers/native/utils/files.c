#include "utils.h"
#include "sha256.h"

#include <nomad.h>
#include <nomad/fsfile.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/proto/fs.h>
#include <nomad/ring.h>
#include <ctype.h>
#include <limits.h>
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
    case NM_FS_E_NOATTR: return "no such fork";
    case NM_FS_E_HANDLES: return "too many open files";
    case NM_FS_E_NFILE: return "too many open files in system";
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


/* ---- Forks: `file::fork` ------------------------------------------
 * A file's named fork is addressed by `::` in the path's last
 * component: `ld file::` lists the forks, `catf file::fork` shows one,
 * cpf/mvf/chn/dlf take a fork wherever they take a file. A lone
 * top-level component is never split (`/9p:[::1]:564` is a mount
 * name). A fork is at most one page. */

static unsigned char fork_buf[PAGE];

/* The fork name (`""` for `file::`) and the file part's length; NULL —
 * a plain path. */
static const char *fork_of(const char *path, size_t *file_len) {
    const char *slash = strrchr(path, '/');
    const char *comp = slash ? slash + 1 : path;
    if (slash == path)
        return nullptr;
    const char *sep = nullptr;
    for (const char *p = comp; (p = strstr(p, "::")) != nullptr; p++)
        sep = p;
    if (!sep || sep == comp)
        return nullptr;
    *file_len = (size_t)(sep - path);
    return sep + 2;
}

static uint64_t fork_name_to_page(struct fs *fs, const char *name, size_t *name_len) {
    size_t n = strlen(name);
    if (!valid_name(name))
        return NM_FS_E_BAD_PATH;
    memcpy(fs->page, name, n + 1);
    *name_len = n;
    return NM_FS_OK;
}

/* XGET into fork_buf. */
static uint64_t fork_get(struct fs *fs, uint64_t file, const char *name, size_t *len) {
    size_t n;
    uint64_t status = fork_name_to_page(fs, name, &n);
    if (status != NM_FS_OK)
        return status;
    uint64_t result[2];
    status = request(fs, NM_FS_OP_XGET, file, 0, true, result, nullptr);
    if (status != NM_FS_OK)
        return status;
    if (result[0] > PAGE)
        return NM_FS_E_IO;
    memcpy(fork_buf, fs->page, (size_t)result[0]);
    *len = (size_t)result[0];
    return NM_FS_OK;
}

/* XSET from fork_buf. */
static uint64_t fork_set(struct fs *fs, uint64_t file, const char *name, size_t len) {
    size_t n = strlen(name);
    if (!valid_name(name))
        return NM_FS_E_BAD_PATH;
    if (n + 1 + len > PAGE)
        return NM_FS_E_BOUNDS;
    memcpy(fs->page, name, n + 1);
    memcpy(fs->page + n + 1, fork_buf, len);
    return request(fs, NM_FS_OP_XSET, file, (uint64_t)len << 32, true, nullptr, nullptr);
}

static uint64_t fork_remove(struct fs *fs, uint64_t file, const char *name) {
    size_t n;
    uint64_t status = fork_name_to_page(fs, name, &n);
    if (status != NM_FS_OK)
        return status;
    return request(fs, NM_FS_OP_XREMOVE, file, 0, true, nullptr, nullptr);
}

/* Opens the file part of `path` (`fork` was split off by fork_of). */
static uint64_t open_fork_file(struct fs *fs, const char *path, size_t file_len, uint64_t *handle) {
    return open_file(fs, path, file_len, handle);
}

/* The whole file (at most one page) into fork_buf. */
static uint64_t read_small(struct fs *fs, uint64_t file, size_t *len) {
    size_t total = 0;
    for (;;) {
        size_t n;
        uint64_t status = read_page(fs, file, total, &n);
        if (status != NM_FS_OK)
            return status;
        if (n == 0)
            break;
        if (total + n > PAGE)
            return NM_FS_E_BOUNDS;
        memcpy(fork_buf + total, fs->page, n);
        total += n;
    }
    *len = total;
    return NM_FS_OK;
}

/* fork_buf's `len` bytes into the file at offset 0 (the page path). */
static uint64_t write_small(struct fs *fs, uint64_t file, size_t len) {
    size_t done = 0;
    while (done < len) {
        size_t step = len - done;
        if (step > PAGE - NM_FS_WRITE_BUF_HEADER)
            step = PAGE - NM_FS_WRITE_BUF_HEADER;
        uint64_t count = step, result[2];
        memcpy(fs->page, &count, sizeof count);
        memcpy(fs->page + NM_FS_WRITE_BUF_HEADER, fork_buf + done, step);
        uint64_t status = request(fs, NM_FS_OP_WRITE_BUF, file, done, true, result, nullptr);
        if (status != NM_FS_OK)
            return status;
        if (result[0] == 0 || result[0] > step)
            return NM_FS_E_IO;
        done += (size_t)result[0];
    }
    return NM_FS_OK;
}

/* `ld file::` — the forks and their sizes (`ld file::name` — one). */
static uint64_t list_forks(struct pad *out, struct fs *fs, uint64_t file, const char *only) {
    uint64_t result[2];
    uint64_t status = request(fs, NM_FS_OP_XLIST, file, 0, true, result, nullptr);
    if (status != NM_FS_OK)
        return status;
    if (result[0] > PAGE)
        return NM_FS_E_IO;
    static char names[PAGE + 1];
    size_t total = (size_t)result[0];
    memcpy(names, fs->page, total);
    names[total] = '\0';
    if (pad_table_begin(out, 2, (const char *[]){"FORK", "SIZE"}) != 0)
        return NM_FS_E_IO;
    pad_table_align(out, 1, PAD_RIGHT);
    bool found = false;
    for (size_t at = 0; at < total;) {
        const char *name = names + at;
        size_t n = strlen(name);
        at += n + 1;
        if (n == 0 || (*only && strcmp(name, only) != 0))
            continue;
        size_t len;
        status = fork_get(fs, file, name, &len);
        if (status != NM_FS_OK)
            break;
        char size[24];
        snprintf(size, sizeof size, "%zu", len);
        if (pad_table_row(out, (const char *[]){name, size}) != 0) {
            status = NM_FS_E_IO;
            break;
        }
        found = true;
    }
    if (pad_table_end(out) != 0 && status == NM_FS_OK)
        status = NM_FS_E_IO;
    if (status == NM_FS_OK && *only && !found)
        status = NM_FS_E_NOATTR;
    return status;
}

/* `catf file::fork`: the text up to the first NUL, then a note for the
 * binary tail (a manifest's signature). */
static void show_fork(struct pad *out, size_t len) {
    const unsigned char *end = memchr(fork_buf, 0, len);
    size_t text = end ? (size_t)(end - fork_buf) : len;
    size_t start = 0;
    for (size_t i = 0; i <= text; i++) {
        if (i == text || fork_buf[i] == '\n') {
            size_t n = i - start;
            if (n && fork_buf[start + n - 1] == '\r')
                n--;
            if (i < text || n)
                pad_text(out, PAD_NORMAL, "%.*s", (int)n, (const char *)fork_buf + start);
            start = i + 1;
        }
    }
    if (text < len) {
        bool zero = true;
        for (size_t i = text; i < len; i++)
            zero = zero && fork_buf[i] == 0;
        pad_text(out, PAD_DIM, "[%zu binary bytes%s]", len - text, zero ? ", all zero (unsigned)" : "");
    }
}

/* `cpf` with a fork on either side (both: fork to fork). */
static int copy_fork(struct pad *out, const char *src, const char *dst) {
    size_t src_len = strlen(src), dst_len = strlen(dst);
    const char *src_fork = fork_of(src, &src_len);
    const char *dst_fork = fork_of(dst, &dst_len);
    if ((src_fork && !*src_fork) || (dst_fork && !*dst_fork))
        return report(out, "cpf", src_fork && !*src_fork ? src : dst, NM_FS_E_BAD_PATH);
    struct fs fs;
    if (fs_connect(&fs, out, "cpf") != 0)
        return 1;
    const char *failed = src;
    uint64_t file, status = open_fork_file(&fs, src, src_len, &file);
    size_t len = 0;
    if (status == NM_FS_OK) {
        if (src_fork) {
            status = fork_get(&fs, file, src_fork, &len);
        } else {
            unsigned kind;
            status = file_kind(&fs, file, &kind);
            if (status == NM_FS_OK)
                status = kind == NM_FS_KIND_FILE ? read_small(&fs, file, &len) : NM_FS_E_NOT_FILE;
        }
        close_file(&fs, file);
    }
    if (status == NM_FS_OK) {
        failed = dst;
        if (dst_fork) {
            status = open_fork_file(&fs, dst, dst_len, &file);
            if (status == NM_FS_OK) {
                status = fork_set(&fs, file, dst_fork, len);
                close_file(&fs, file);
            }
        } else {
            status = create(&fs, dst, NM_FS_KIND_FILE, &file);
            if (status == NM_FS_OK) {
                status = write_small(&fs, file, len);
                close_file(&fs, file);
            }
        }
    }
    fs_disconnect(&fs);
    return report(out, "cpf", failed, status);
}

/* `mvf a::x b::y` / `chn a::x y`: the fork moves (set, then remove). */
static int move_fork(struct pad *out, const char *cmd, const char *src, const char *dst, bool same_file) {
    size_t src_len = strlen(src), dst_len = strlen(dst);
    const char *src_fork = fork_of(src, &src_len);
    const char *dst_fork = same_file ? dst : fork_of(dst, &dst_len);
    if (!src_fork || !*src_fork || !dst_fork || !*dst_fork)
        return report(out, cmd, src_fork && *src_fork ? dst : src, NM_FS_E_BAD_PATH);
    if (same_file) {
        dst = src;
        dst_len = src_len;
    }
    struct fs fs;
    if (fs_connect(&fs, out, cmd) != 0)
        return 1;
    const char *failed = src;
    uint64_t from, to, status = open_fork_file(&fs, src, src_len, &from);
    if (status == NM_FS_OK) {
        size_t len;
        status = fork_get(&fs, from, src_fork, &len);
        if (status == NM_FS_OK) {
            failed = dst;
            status = open_fork_file(&fs, dst, dst_len, &to);
            if (status == NM_FS_OK) {
                status = fork_set(&fs, to, dst_fork, len);
                close_file(&fs, to);
            }
            /* The same fork under the same name is a no-op, not a loss. */
            bool same = src_len == dst_len && memcmp(src, dst, src_len) == 0 && strcmp(src_fork, dst_fork) == 0;
            if (status == NM_FS_OK && !same) {
                failed = src;
                status = fork_remove(&fs, from, src_fork);
            }
        }
        close_file(&fs, from);
    }
    fs_disconnect(&fs);
    return report(out, cmd, failed, status);
}

int ld(struct pad *out, int argc, char **argv) {
    if (argc > 1)
        return usage(out, "ld [directory | file::[fork]]");
    const char *path = argc == 1 ? argv[0] : ".";
    struct fs fs;
    if (fs_connect(&fs, out, "ld") != 0)
        return 1;
    size_t file_len;
    const char *fork = fork_of(path, &file_len);
    if (fork) {
        uint64_t file, status = open_fork_file(&fs, path, file_len, &file);
        if (status == NM_FS_OK) {
            status = list_forks(out, &fs, file, fork);
            close_file(&fs, file);
        }
        fs_disconnect(&fs);
        return report(out, "ld", path, status);
    }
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

static uint64_t show_text_from(struct pad *out, struct fs *fs, uint64_t file, uint64_t offset) {
    char line[1028];
    size_t used = 0;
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
        return usage(out, "catf file[::fork]");
    struct fs fs;
    if (fs_connect(&fs, out, "catf") != 0)
        return 1;
    size_t file_len;
    const char *fork = fork_of(argv[0], &file_len);
    if (fork) {
        uint64_t file, status = *fork ? open_fork_file(&fs, argv[0], file_len, &file) : NM_FS_E_BAD_PATH;
        if (status == NM_FS_OK) {
            size_t len;
            status = fork_get(&fs, file, fork, &len);
            if (status == NM_FS_OK)
                show_fork(out, len);
            close_file(&fs, file);
        }
        fs_disconnect(&fs);
        return report(out, "catf", argv[0], status);
    }
    uint64_t file;
    uint64_t status = open_path(&fs, argv[0], &file);
    if (status == NM_FS_OK) {
        unsigned kind;
        status = file_kind(&fs, file, &kind);
        if (status == NM_FS_OK)
            status = kind == NM_FS_KIND_FILE ? show_text_from(out, &fs, file, 0) : NM_FS_E_NOT_FILE;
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
        return usage(out, "cpf source[::fork] destination[::fork]");
    {
        size_t n;
        if (fork_of(argv[0], &n) || fork_of(argv[1], &n))
            return copy_fork(out, argv[0], argv[1]);
    }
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
        return usage(out, "dlf file[::fork]");
    struct fs fs;
    if (fs_connect(&fs, out, "dlf") != 0)
        return 1;
    size_t file_len;
    const char *fork = fork_of(argv[0], &file_len);
    if (fork) {
        uint64_t file, status = *fork ? open_fork_file(&fs, argv[0], file_len, &file) : NM_FS_E_BAD_PATH;
        if (status == NM_FS_OK) {
            status = fork_remove(&fs, file, fork);
            close_file(&fs, file);
        }
        fs_disconnect(&fs);
        return report(out, "dlf", argv[0], status);
    }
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
    if (argc != 2)
        return usage(out, "mvf source[::fork] destination[::fork]");
    size_t n;
    if (fork_of(argv[0], &n) || fork_of(argv[1], &n))
        return move_fork(out, "mvf", argv[0], argv[1], false);
    return rename_path(out, "mvf", argv[0], argv[1], false);
}

int chn(struct pad *out, int argc, char **argv) {
    if (argc != 2)
        return usage(out, "chn path[::fork] new-name");
    size_t n;
    if (fork_of(argv[0], &n))
        return move_fork(out, "chn", argv[0], argv[1], true);
    return rename_path(out, "chn", argv[0], argv[1], true);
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

int df(struct pad *out, int argc, char **argv) {
    if (argc > 1)
        return usage(out, "df [PATH]");
    const char *path = argc ? argv[0] : "/";
    struct fs fs;
    if (fs_connect(&fs, out, "df") != 0)
        return 1;
    uint64_t file, result[2];
    uint64_t status = open_path(&fs, path, &file);
    if (status == NM_FS_OK) {
        status = request(&fs, NM_FS_OP_STATVFS, file, 0, true, result, nullptr);
        if (status == NM_FS_OK && result[0] != NM_FS_STATVFS_FIXED)
            status = NM_FS_E_IO;
        if (status == NM_FS_OK) {
            uint64_t unit = le64(fs.page);
            uint64_t total = le64(fs.page + 8);
            uint64_t free_blocks = le64(fs.page + 16);
            if (total == 0 && free_blocks == 0)
                pad_text(out, PAD_NORMAL, "%s: block capacity unavailable", path);
            else
                pad_text(out, PAD_NORMAL, "%s: %llu total, %llu free (%llu bytes/block)",
                         path, (unsigned long long)total, (unsigned long long)free_blocks,
                         (unsigned long long)unit);
        }
        close_file(&fs, file);
    }
    fs_disconnect(&fs);
    return report(out, "df", path, status);
}

static uint64_t stat_file(struct fs *fs, uint64_t file) {
    uint64_t result[2];
    uint64_t status = request(fs, NM_FS_OP_STAT, file, 0, true, result, nullptr);
    if (status == NM_FS_OK &&
        (result[0] < NM_FS_STAT_FIXED || result[0] > PAGE ||
         fs->page[NM_FS_STAT_KIND_OFFSET] > NM_FS_KIND_SYMLINK))
        return NM_FS_E_IO;
    return status;
}

int nomad_stat(struct pad *out, int argc, char **argv) {
    if (argc != 1)
        return usage(out, "stat PATH");
    struct fs fs;
    if (fs_connect(&fs, out, "stat") != 0)
        return 1;
    uint64_t file;
    uint64_t status = open_path(&fs, argv[0], &file);
    if (status == NM_FS_OK) {
        status = stat_file(&fs, file);
        if (status == NM_FS_OK) {
            static const char *const kinds[] = {"file", "directory", "symlink"};
            pad_text(out, PAD_NORMAL, "%s: %s, %llu bytes", argv[0],
                     kinds[fs.page[NM_FS_STAT_KIND_OFFSET]],
                     (unsigned long long)le64(fs.page + NM_FS_STAT_SIZE_OFFSET));
        }
        close_file(&fs, file);
    }
    fs_disconnect(&fs);
    return report(out, "stat", argv[0], status);
}

static bool line_args(int argc, char **argv, uint64_t *count, const char **path) {
    *count = 10;
    if (argc == 1) {
        *path = argv[0];
        return true;
    }
    if (argc != 3 || strcmp(argv[0], "-n") != 0 || !argv[1][0])
        return false;
    uint64_t value = 0;
    for (const char *c = argv[1]; *c; ++c) {
        if (*c < '0' || *c > '9' || value > (UINT64_MAX - (unsigned)(*c - '0')) / 10)
            return false;
        value = value * 10 + (unsigned)(*c - '0');
    }
    *count = value;
    *path = argv[2];
    return true;
}

static uint64_t show_tail(struct pad *out, struct fs *fs, uint64_t file, uint64_t count) {
    if (count == 0)
        return NM_FS_OK;
    uint64_t status = stat_file(fs, file);
    if (status != NM_FS_OK)
        return status;
    if (fs->page[NM_FS_STAT_KIND_OFFSET] != NM_FS_KIND_FILE)
        return NM_FS_E_NOT_FILE;
    uint64_t size = le64(fs->page + NM_FS_STAT_SIZE_OFFSET);
    for (uint64_t end = size; end != 0;) {
        uint64_t start = (end - 1) / PAGE * PAGE;
        size_t len;
        status = read_page(fs, file, start, &len);
        if (status != NM_FS_OK)
            return status;
        if (len < end - start)
            return NM_FS_E_IO;
        for (size_t i = (size_t)(end - start); i > 0; --i) {
            if (fs->page[i - 1] == '\n' && start + i != size && --count == 0)
                return show_text_from(out, fs, file, start + i);
        }
        end = start;
    }
    return show_text_from(out, fs, file, 0);
}

int tail(struct pad *out, int argc, char **argv) {
    uint64_t count;
    const char *path;
    if (!line_args(argc, argv, &count, &path))
        return usage(out, "tail [-n COUNT] FILE");
    struct fs fs;
    if (fs_connect(&fs, out, "tail") != 0)
        return 1;
    uint64_t file;
    uint64_t status = open_path(&fs, path, &file);
    if (status == NM_FS_OK) {
        status = show_tail(out, &fs, file, count);
        close_file(&fs, file);
    }
    fs_disconnect(&fs);
    return report(out, "tail", path, status);
}

/* srv-log's own volume spelling (its volume_path): the first stick is
 * plain "usb", the next "usb1", ...; a partition rides as ".P". */
static size_t log_volume_path(char *out, size_t cap, unsigned disk, unsigned part) {
    size_t n = (size_t)snprintf(out, cap, "/usb");
    if (disk)
        n += (size_t)snprintf(out + n, cap - n, "%u", disk);
    if (part)
        n += (size_t)snprintf(out + n, cap - n, ".%u", part);
    return n;
}

/* The active journal: srv-log keeps the log on the volume that carries
 * the boot package, in this very scan order and with these very names.
 * logread without arguments shows THAT log - not the first stale
 * nomad.log a multi-volume machine happens to expose. An error on one
 * volume does not stop the scan (the writer's own rule); with no boot
 * volume anywhere, the first log found is the best answer there is. */
static uint64_t open_active_log(struct fs *fs, uint64_t *file) {
    char volume[24], path[48];
    bool boot_volume = false;
    for (unsigned disk = 0; disk < 4 && !boot_volume; ++disk) {
        for (unsigned part = 0; part <= 8; ++part) {
            size_t n = log_volume_path(volume, sizeof volume, disk, part);
            snprintf(path, sizeof path, "%.*s/nomad/boot.pak", (int)n, volume);
            uint64_t probe, status = open_path(fs, path, &probe);
            if (status == NM_FS_OK) {
                close_file(fs, probe);
                boot_volume = true;
                snprintf(path, sizeof path, "%.*s/nomad.log", (int)n, volume);
                status = open_path(fs, path, file);
                if (status == NM_FS_OK)
                    return NM_FS_OK;
                /* The boot volume is found: its missing log is the
                 * honest answer (srv-log creates it moments later). */
                return status;
            }
        }
    }
    /* No boot package anywhere: fall back to the first log on any
     * volume, the pre-boot-volume behaviour. */
    for (unsigned disk = 0; disk < 4; ++disk) {
        for (unsigned part = 0; part <= 8; ++part) {
            size_t n = log_volume_path(volume, sizeof volume, disk, part);
            snprintf(path, sizeof path, "%.*s/nomad.log", (int)n, volume);
            uint64_t status = open_path(fs, path, file);
            if (status == NM_FS_OK)
                return NM_FS_OK;
        }
    }
    return NM_FS_E_NOT_FOUND;
}

int logread(struct pad *out, int argc, char **argv) {
    if (argc > 1)
        return usage(out, "logread [FILE]");
    struct fs fs;
    if (fs_connect(&fs, out, "logread") != 0)
        return 1;

    uint64_t file;
    uint64_t status;
    if (argc == 1) {
        status = open_path(&fs, argv[0], &file); /* the explicit path wins */
    } else {
        status = open_active_log(&fs, &file);
    }
    if (status == NM_FS_OK) {
        status = show_tail(out, &fs, file, 50);
        close_file(&fs, file);
    }
    fs_disconnect(&fs);
    return report(out, "logread", argc ? argv[0] : "nomad.log", status);
}

static int read_lines(struct pad *out, const char *command, const char *path,
                      const char *literal, uint64_t count) {
    struct fs fs;
    if (fs_connect(&fs, out, command) != 0)
        return literal ? 2 : 1;
    uint64_t file;
    uint64_t status = open_path(&fs, path, &file);
    if (status != NM_FS_OK) {
        fs_disconnect(&fs);
        report(out, command, path, status);
        return literal ? 2 : 1;
    }
    char *line = nullptr;
    size_t used = 0, capacity = 0;
    bool matched = false;
    for (uint64_t offset = 0; count && status == NM_FS_OK;) {
        size_t len;
        status = read_page(&fs, file, offset, &len);
        if (status != NM_FS_OK)
            break;
        for (size_t i = 0; i < len || (!len && used); ++i) {
            unsigned char ch = len ? fs.page[i] : '\n';
            if (used + 1 >= capacity) {
                if (capacity >= INT_MAX / 2) {
                    status = NM_FS_E_BOUNDS;
                    break;
                }
                size_t next = capacity ? capacity * 2 : 256;
                char *buffer = realloc(line, next);
                if (!buffer) {
                    status = NM_FS_E_IO;
                    break;
                }
                line = buffer;
                capacity = next;
            }
            if (ch != '\n') {
                line[used++] = ch ? (char)ch : ' ';
                continue;
            }
            line[used] = '\0';
            if (!literal || strstr(line, literal)) {
                matched = true;
                pad_text(out, PAD_NORMAL, "%s", line);
            }
            used = 0;
            if (--count == 0)
                break;
        }
        if (!len)
            break;
        if (offset > UINT64_MAX - len) {
            status = NM_FS_E_BOUNDS;
            break;
        }
        offset += len;
    }
    free(line);
    close_file(&fs, file);
    fs_disconnect(&fs);
    if (status != NM_FS_OK) {
        report(out, command, path, status);
        return literal ? 2 : 1;
    }
    return literal && !matched ? 1 : 0;
}

int head(struct pad *out, int argc, char **argv) {
    uint64_t count;
    const char *path;
    if (!line_args(argc, argv, &count, &path))
        return usage(out, "head [-n COUNT] FILE");
    return read_lines(out, "head", path, nullptr, count);
}

int grep(struct pad *out, int argc, char **argv) {
    int start = argc > 0 && strcmp(argv[0], "-F") == 0 ? 1 : 0;
    if (argc - start != 2)
        return usage(out, "grep [-F] LITERAL FILE");
    return read_lines(out, "grep", argv[start + 1], argv[start], UINT64_MAX);
}

static uint64_t inspect_bytes(struct pad *out, struct fs *fs, uint64_t file, bool hex, const char *path) {
    uint64_t offset = 0, lines = 0, words = 0;
    bool in_word = false;
    for (;;) {
        size_t len;
        uint64_t status = read_page(fs, file, offset, &len);
        if (status != NM_FS_OK)
            return status;
        if (!len)
            break;
        if (offset > UINT64_MAX - len)
            return NM_FS_E_BOUNDS;
        if (hex) {
            for (size_t i = 0; i < len; i += 16) {
                char row[49];
                static const char digits[] = "0123456789abcdef";
                size_t n = len - i < 16 ? len - i : 16;
                for (size_t j = 0; j < n; ++j) {
                    unsigned char byte = fs->page[i + j];
                    row[3 * j] = ' ';
                    row[3 * j + 1] = digits[byte >> 4];
                    row[3 * j + 2] = digits[byte & 15];
                }
                row[3 * n] = '\0';
                pad_text(out, PAD_NORMAL, "%08llx%s", (unsigned long long)(offset + i), row);
            }
        } else {
            for (size_t i = 0; i < len; ++i) {
                unsigned char byte = fs->page[i];
                lines += byte == '\n';
                bool word = !isspace(byte);
                words += word && !in_word;
                in_word = word;
            }
        }
        offset += len;
    }
    if (!hex)
        pad_text(out, PAD_NORMAL, "%llu %llu %llu %s", (unsigned long long)lines,
                 (unsigned long long)words, (unsigned long long)offset, path);
    return NM_FS_OK;
}

static int inspect_file(struct pad *out, int argc, char **argv, bool hex) {
    const char *command = hex ? "hexdump" : "wc";
    if (argc != 1)
        return usage(out, hex ? "hexdump FILE" : "wc FILE");
    struct fs fs;
    if (fs_connect(&fs, out, command) != 0)
        return 1;
    uint64_t file;
    uint64_t status = open_path(&fs, argv[0], &file);
    if (status == NM_FS_OK) {
        status = inspect_bytes(out, &fs, file, hex, argv[0]);
        close_file(&fs, file);
    }
    fs_disconnect(&fs);
    return report(out, command, argv[0], status);
}

int wc(struct pad *out, int argc, char **argv) {
    return inspect_file(out, argc, argv, false);
}

int hexdump(struct pad *out, int argc, char **argv) {
    return inspect_file(out, argc, argv, true);
}

/* READDIR batches share fs->page with WALK and STAT, so keep the current
 * batch in this directory's own buffer while visiting its children. */
static uint64_t visit_tree(struct pad *out, struct fs *fs, uint64_t dir,
                           const char *path, bool listing, uint64_t *bytes) {
    unsigned char *batch = malloc(PAGE);
    if (!batch)
        return NM_FS_E_IO;
    uint64_t status = NM_FS_OK;
    for (uint64_t cookie = 0; status == NM_FS_OK && cookie != NM_FS_READDIR_END;) {
        uint64_t result[2];
        status = request(fs, NM_FS_OP_READDIR, dir, cookie, true, result, nullptr);
        if (status != NM_FS_OK)
            break;
        size_t len = (size_t)result[0];
        if (result[0] > PAGE || (result[1] != NM_FS_READDIR_END && (!len || result[1] == cookie))) {
            status = NM_FS_E_IO;
            break;
        }
        cookie = result[1];
        memcpy(batch, fs->page, len);
        for (size_t at = 0; at < len;) {
            size_t left = len - at;
            if (left <= NM_FS_STAT_FIXED) {
                status = NM_FS_E_IO;
                break;
            }
            const unsigned char *entry = batch + at;
            const char *name = (const char *)entry + NM_FS_STAT_FIXED;
            const char *end = memchr(name, 0, left - NM_FS_STAT_FIXED);
            size_t name_len = end ? (size_t)(end - name) : 0;
            size_t row = NM_FS_STAT_FIXED + ((name_len + 8) & ~(size_t)7);
            unsigned kind = entry[NM_FS_STAT_KIND_OFFSET];
            if (!name_len || name_len > NM_FS_NAME_MAX ||
                row > left || kind > NM_FS_KIND_SYMLINK) {
                status = NM_FS_E_IO;
                break;
            }
            at += row;
            if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
                continue;

            size_t base_len = strlen(path);
            size_t slash = base_len && path[base_len - 1] != '/';
            if (base_len + slash + name_len >= PAGE) {
                status = NM_FS_E_NAME_TOO_LONG;
                break;
            }
            char *child_path = malloc(base_len + slash + name_len + 1);
            if (!child_path) {
                status = NM_FS_E_IO;
                break;
            }
            memcpy(child_path, path, base_len);
            if (slash)
                child_path[base_len] = '/';
            memcpy(child_path + base_len + slash, name, name_len + 1);

            if (listing)
                pad_text(out, PAD_NORMAL, "%s", child_path);
            if (kind == NM_FS_KIND_DIR) {
                memcpy(fs->page, name, name_len + 1);
                uint64_t child[2];
                status = request(fs, NM_FS_OP_WALK, dir, 0, true, child, nullptr);
                if (status == NM_FS_OK) {
                    status = visit_tree(out, fs, child[0], child_path, listing, bytes);
                    close_file(fs, child[0]);
                }
            } else {
                uint64_t size = le64(entry + NM_FS_STAT_SIZE_OFFSET);
                if (size > UINT64_MAX - *bytes)
                    status = NM_FS_E_BOUNDS;
                else
                    *bytes += size;
            }
            free(child_path);
            if (status != NM_FS_OK)
                break;
        }
    }
    free(batch);
    return status;
}

static int walk_tree(struct pad *out, int argc, char **argv, bool listing) {
    const char *command = listing ? "find" : "du";
    if (argc > 1)
        return usage(out, listing ? "find [PATH]" : "du [PATH]");
    const char *path = argc ? argv[0] : ".";
    struct fs fs;
    if (fs_connect(&fs, out, command) != 0)
        return 1;
    uint64_t file, bytes = 0;
    uint64_t status = open_path(&fs, path, &file);
    if (status == NM_FS_OK) {
        status = stat_file(&fs, file);
        if (status == NM_FS_OK) {
            if (listing)
                pad_text(out, PAD_NORMAL, "%s", path);
            if (fs.page[NM_FS_STAT_KIND_OFFSET] == NM_FS_KIND_DIR)
                status = visit_tree(out, &fs, file, path, listing, &bytes);
            else
                bytes = le64(fs.page + NM_FS_STAT_SIZE_OFFSET);
        }
        close_file(&fs, file);
    }
    if (!listing && status == NM_FS_OK)
        pad_text(out, PAD_NORMAL, "%llu logical bytes\t%s", (unsigned long long)bytes, path);
    fs_disconnect(&fs);
    return report(out, command, path, status);
}

int find(struct pad *out, int argc, char **argv) {
    return walk_tree(out, argc, argv, true);
}

int du(struct pad *out, int argc, char **argv) {
    return walk_tree(out, argc, argv, false);
}

int sha256sum(struct pad *out, int argc, char **argv) {
    if (argc != 1)
        return usage(out, "sha256sum FILE");
    struct fs fs;
    if (fs_connect(&fs, out, "sha256sum") != 0)
        return 1;
    uint64_t file;
    uint64_t status = open_path(&fs, argv[0], &file);
    if (status == NM_FS_OK) {
        struct sha256 sha;
        sha256_init(&sha);
        for (uint64_t offset = 0;;) {
            size_t len;
            status = read_page(&fs, file, offset, &len);
            if (status != NM_FS_OK || !len)
                break;
            if (offset > (UINT64_MAX >> 3) - len) {
                status = NM_FS_E_BOUNDS;
                break;
            }
            sha256_update(&sha, fs.page, len);
            offset += len;
        }
        if (status == NM_FS_OK) {
            unsigned char hash[32];
            char text[65];
            sha256_final(&sha, hash);
            static const char digits[] = "0123456789abcdef";
            for (unsigned i = 0; i < sizeof hash; ++i) {
                text[2 * i] = digits[hash[i] >> 4];
                text[2 * i + 1] = digits[hash[i] & 15];
            }
            text[64] = '\0';
            pad_text(out, PAD_NORMAL, "%s  %s", text, argv[0]);
        }
        close_file(&fs, file);
    }
    fs_disconnect(&fs);
    return report(out, "sha256sum", argv[0], status);
}
