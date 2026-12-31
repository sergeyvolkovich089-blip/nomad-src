/* The commands for what files used to be: old states (`name;12`), what was
 * removed, and whether either is kept at all. The server decides who may do
 * what (HLFS-spec §9); a command that destroys says what, and does it only
 * with --yes. */
#include "files.h"
#include "utils.h"

#include <nomad/fsfile.h>
#include <nomad/pad.h>
#include <nomad/proto/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PAGE 4096u
#define HOUR_MS UINT64_C(3600000)

struct states {
    struct nm_fs_version_row *rows;
    size_t len;
};

struct removed {
    struct nm_fs_trash_row *rows;
    size_t len;
};

static uint64_t ask(struct nm_fs *fs, uint64_t op, uint64_t a, uint64_t b, uint64_t result[2]) {
    return nm_fs_request(fs, op, a, b, false, result, nullptr);
}

/* A time of the wire, as `date` prints it. */
static const char *when(char text[static 24], uint64_t ms) {
    time_t seconds = (time_t)(ms / 1000);
    struct tm utc;
    if (!ms || !gmtime_r(&seconds, &utc))
        return strcpy(text, "-");
    snprintf(text, 24, "%04d-%02d-%02d %02d:%02d:%02d", utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour,
             utc.tm_min, utc.tm_sec);
    return text;
}

/* Every row of a list the server gives in pages. */
static uint64_t load_rows(struct nm_fs *fs, uint64_t op, uint64_t handle, size_t size, void **rows, size_t *len) {
    *rows = nullptr;
    *len = 0;
    uint64_t next = 0;
    do {
        uint64_t result[2];
        uint64_t status = nm_fs_request(fs, op, handle, next, true, result, nullptr);
        if (status == NM_FS_OK && (result[0] > PAGE / size || (result[1] && (!result[0] || result[1] == next))))
            status = NM_FS_E_IO;
        void *more = nullptr;
        if (status == NM_FS_OK && !(more = realloc(*rows, (*len + (size_t)result[0] + 1) * size)))
            status = NM_FS_E_IO;
        if (status != NM_FS_OK) {
            free(*rows);
            *rows = nullptr;
            *len = 0;
            return status;
        }
        *rows = more;
        memcpy((char *)more + *len * size, fs->page, (size_t)result[0] * size);
        *len += (size_t)result[0];
        next = result[1];
    } while (next);
    return NM_FS_OK;
}

static_assert(sizeof(struct nm_fs_version_row) == NM_FS_VERSION_ROW_LEN, "a wire row is the struct itself");
static_assert(sizeof(struct nm_fs_trash_row) == NM_FS_TRASH_ROW_LEN, "a wire row is the struct itself");

static uint64_t load_states(struct nm_fs *fs, uint64_t file, struct states *all) {
    void *rows;
    uint64_t status = load_rows(fs, NM_FS_OP_VERSIONS, file, sizeof *all->rows, &rows, &all->len);
    all->rows = rows;
    if (status == NM_FS_OK && all->len == 0)
        status = NM_FS_E_IO;
    return status;
}

static uint64_t load_removed(struct nm_fs *fs, uint64_t dir, struct removed *all) {
    void *rows;
    uint64_t status = load_rows(fs, NM_FS_OP_TRASH, dir, sizeof *all->rows, &rows, &all->len);
    all->rows = rows;
    for (size_t i = 0; i < all->len; i++)
        all->rows[i].name[sizeof all->rows[i].name - 1] = 0;
    return status;
}

/* ---- vers, keepv ---------------------------------------------------- */

int vers(struct pad *out, int argc, char **argv) {
    if (argc != 1)
        return fs_usage(out, "vers FILE");
    struct nm_fs fs;
    if (fs_connect(&fs, out, "vers") != 0)
        return 1;
    uint64_t file;
    uint64_t status = fs_open(&fs, argv[0], strlen(argv[0]), &file);
    if (status == NM_FS_OK) {
        struct states all;
        status = load_states(&fs, file, &all);
        if (status == NM_FS_OK && pad_table_begin(out, 4, (const char *[]){"STATE", "SAVED (UTC)", "SIZE", "LABEL"}) != 0)
            status = NM_FS_E_IO;
        if (status == NM_FS_OK) {
            pad_table_align(out, 0, PAD_RIGHT);
            pad_table_align(out, 2, PAD_RIGHT);
            for (size_t i = 0; i < all.len && status == NM_FS_OK; i++) {
                const struct nm_fs_version_row *row = &all.rows[i];
                char no[24], saved[24], size[24], label[80];
                snprintf(no, sizeof no, "%u%s", (unsigned)row->no, row->flags & NM_FS_VERSION_PRESENT ? " now" : "");
                snprintf(size, sizeof size, "%llu", (unsigned long long)row->size);
                snprintf(label, sizeof label, "%.64s", (const char *)row->label);
                if (!label[0] && row->flags & NM_FS_VERSION_KEPT)
                    strcpy(label, "(kept)");
                if (pad_table_row(out, (const char *[]){no, when(saved, row->mtime_ms), size, label}) != 0)
                    status = NM_FS_E_IO;
            }
            if (pad_table_end(out) != 0 && status == NM_FS_OK)
                status = NM_FS_E_IO;
        }
        free(all.rows);
        nm_fs_close(&fs, file);
    }
    nm_fs_disconnect(&fs);
    return fs_report(out, "vers", argv[0], status);
}

int keepv(struct pad *out, int argc, char **argv) {
    if (argc < 1 || argc > 2)
        return fs_usage(out, "keepv FILE [LABEL]");
    const char *label = argc == 2 ? argv[1] : nullptr;
    if (label && (!label[0] || strlen(label) > NM_FS_LABEL_FRAME_LEN)) {
        pad_text(out, PAD_ERROR, "keepv: a label is 1 to %d bytes long", (int)NM_FS_LABEL_FRAME_LEN);
        return 2;
    }
    struct nm_fs fs;
    if (fs_connect(&fs, out, "keepv") != 0)
        return 1;
    uint64_t file;
    uint64_t status = fs_open(&fs, argv[0], strlen(argv[0]), &file);
    if (status == NM_FS_OK) {
        if (label) {
            memset(fs.page, 0, NM_FS_LABEL_FRAME_LEN);
            memcpy(fs.page, label, strlen(label));
        }
        uint64_t result[2];
        status = nm_fs_request(&fs, NM_FS_OP_KEEP, file, 0, label != nullptr, result, nullptr);
        nm_fs_close(&fs, file);
        if (status == NM_FS_OK)
            pad_text(out, PAD_NORMAL, "%s;%llu is kept%s%s", argv[0], (unsigned long long)result[0], label ? " as " : "",
                     label ? label : "");
    }
    nm_fs_disconnect(&fs);
    if (label && status == NM_FS_E_EXISTS) {
        pad_text(out, PAD_ERROR, "keepv: %s: another state has the label %s", argv[0], label);
        return 1;
    }
    if (label && status == NM_FS_E_BAD_PATH) {
        pad_text(out, PAD_ERROR, "keepv: %s: a label starts with a letter and has no spaces, ; / or *", label);
        return 1;
    }
    return fs_report(out, "keepv", argv[0], status);
}

/* ---- trash, undel --------------------------------------------------- */

int trash(struct pad *out, int argc, char **argv) {
    if (argc > 1)
        return fs_usage(out, "trash [DIRECTORY]");
    const char *path = argc ? argv[0] : ".";
    struct nm_fs fs;
    if (fs_connect(&fs, out, "trash") != 0)
        return 1;
    uint64_t dir;
    uint64_t status = fs_open(&fs, path, strlen(path), &dir);
    if (status == NM_FS_OK) {
        struct removed all;
        status = load_removed(&fs, dir, &all);
        if (status == NM_FS_OK &&
            pad_table_begin(out, 5, (const char *[]){"NAME", "TYPE", "REMOVED (UTC)", "ON DISK", "ID"}) != 0)
            status = NM_FS_E_IO;
        if (status == NM_FS_OK) {
            pad_table_align(out, 3, PAD_RIGHT);
            pad_table_align(out, 4, PAD_RIGHT);
            for (size_t i = 0; i < all.len && status == NM_FS_OK; i++) {
                const struct nm_fs_trash_row *row = &all.rows[i];
                char at[24], size[24], id[24], type[16];
                snprintf(type, sizeof type, "%s%s", row->kind == NM_FS_KIND_DIR ? "dir" : "file",
                         row->flags & NM_FS_TRASH_KEPT ? ", kept" : "");
                if (row->bytes == NM_FS_TRASH_UNCOUNTED)
                    strcpy(size, "?");
                else
                    snprintf(size, sizeof size, "%llu", (unsigned long long)row->bytes);
                snprintf(id, sizeof id, "%llu", (unsigned long long)row->id);
                if (pad_table_row(out, (const char *[]){(const char *)row->name, type, when(at, row->time_ms), size, id}) != 0)
                    status = NM_FS_E_IO;
            }
            if (pad_table_end(out) != 0 && status == NM_FS_OK)
                status = NM_FS_E_IO;
        }
        free(all.rows);
        nm_fs_close(&fs, dir);
    }
    nm_fs_disconnect(&fs);
    return fs_report(out, "trash", path, status);
}

/* A number, all of the text. */
static bool number(const char *text, uint64_t *value) {
    *value = 0;
    for (const char *c = text; *c; c++) {
        if (*c < '0' || *c > '9' || *value > (UINT64_MAX - 9) / 10)
            return false;
        *value = *value * 10 + (unsigned)(*c - '0');
    }
    return text[0] != 0;
}

/* The last thing removed under `name`, or the one with the id. */
static const struct nm_fs_trash_row *last_removed(const struct removed *all, const char *name, uint64_t id) {
    const struct nm_fs_trash_row *found = nullptr;
    for (size_t i = 0; i < all->len; i++) {
        const struct nm_fs_trash_row *row = &all->rows[i];
        if (strcmp((const char *)row->name, name) == 0 && (!id || row->id == id) && (!found || row->time_ms >= found->time_ms))
            found = row;
    }
    return found;
}

static uint64_t walk(struct nm_fs *fs, uint64_t dir, const char *name, uint64_t *child) {
    uint64_t result[2];
    strcpy((char *)fs->page, name);
    uint64_t status = nm_fs_request(fs, NM_FS_OP_WALK, dir, 0, true, result, nullptr);
    if (status == NM_FS_OK)
        *child = result[0];
    return status;
}

/* What a directory lost since `since`, brought back into it: a program that
 * deletes a tree file by file leaves each in the trash of its directory. */
static uint64_t undel_inside(struct nm_fs *fs, uint64_t dir, uint64_t since, unsigned *count) {
    struct removed all;
    uint64_t status = load_removed(fs, dir, &all);
    for (size_t i = 0; i < all.len && status == NM_FS_OK; i++) {
        const struct nm_fs_trash_row *row = &all.rows[i];
        const char *name = (const char *)row->name;
        if (row->time_ms < since || last_removed(&all, name, 0) != row)
            continue;
        status = ask(fs, NM_FS_OP_RESTORE, dir, row->id, nullptr);
        if (status == NM_FS_E_EXISTS) {
            /* Something newer lives under the name: it stays. */
            status = NM_FS_OK;
            continue;
        }
        if (status != NM_FS_OK)
            break;
        ++*count;
        uint64_t child;
        if (row->kind == NM_FS_KIND_DIR && (status = walk(fs, dir, name, &child)) == NM_FS_OK) {
            status = undel_inside(fs, child, row->time_ms > HOUR_MS ? row->time_ms - HOUR_MS : 0, count);
            nm_fs_close(fs, child);
        }
    }
    free(all.rows);
    return status;
}

int undel(struct pad *out, int argc, char **argv) {
    static const char *const syntax = "undel [-r] [-i ID] PATH [DESTINATION]";
    bool inside = false;
    uint64_t id = 0;
    while (argc && argv[0][0] == '-') {
        if (strcmp(argv[0], "-r") == 0) {
            inside = true;
        } else if (strcmp(argv[0], "-i") == 0 && argc > 1 && number(argv[1], &id) && id) {
            argc--, argv++;
        } else {
            return fs_usage(out, syntax);
        }
        argc--, argv++;
    }
    if (argc < 1 || argc > 2)
        return fs_usage(out, syntax);
    const char *failed = argv[0], *to = argc == 2 ? argv[1] : argv[0];
    struct path_parts old, new;
    uint64_t status = fs_split_path(argv[0], &old);
    if (status == NM_FS_OK && (status = fs_split_path(to, &new)) != NM_FS_OK)
        failed = to;
    if (status != NM_FS_OK)
        return fs_report(out, "undel", failed, status);

    struct nm_fs fs;
    if (fs_connect(&fs, out, "undel") != 0)
        return 1;
    uint64_t from, place = 0;
    status = fs_open_parent(&fs, argv[0], old, &from);
    if (status == NM_FS_OK) {
        struct removed all;
        const struct nm_fs_trash_row *row = nullptr;
        status = load_removed(&fs, from, &all);
        if (status == NM_FS_OK && !(row = last_removed(&all, old.name, id)))
            status = NM_FS_E_NOT_FOUND;
        if (status == NM_FS_OK && (status = fs_open_parent(&fs, to, new, &place)) != NM_FS_OK)
            failed = to;
        if (status == NM_FS_OK) {
            struct nm_fs_place_frame frame = {.dir = place};
            strcpy((char *)frame.name, new.name);
            failed = to;
            if (nm_fs_place_frame_encode(&frame, fs.page, PAGE))
                status = nm_fs_request(&fs, NM_FS_OP_RESTORE, from, row->id, true, nullptr, nullptr);
            else
                status = NM_FS_E_BAD_PATH;
            unsigned count = 0;
            uint64_t dir;
            if (status == NM_FS_OK && inside && row->kind == NM_FS_KIND_DIR &&
                (status = walk(&fs, place, new.name, &dir)) == NM_FS_OK) {
                status = undel_inside(&fs, dir, row->time_ms > HOUR_MS ? row->time_ms - HOUR_MS : 0, &count);
                nm_fs_close(&fs, dir);
            }
            if (count)
                pad_text(out, PAD_NORMAL, "%s: %u more inside", to, count);
            nm_fs_close(&fs, place);
        }
        free(all.rows);
        nm_fs_close(&fs, from);
    }
    nm_fs_disconnect(&fs);
    if (status == NM_FS_E_EXISTS && argc == 1) {
        pad_text(out, PAD_ERROR, "undel: %s: the name is taken; give another as the second argument", to);
        return 1;
    }
    return fs_report(out, "undel", failed, status);
}

/* ---- dlt, purge ----------------------------------------------------- */

/* Empties a directory one entry after another, where the file system cannot
 * take a tree away at once. */
static uint64_t remove_inside(struct nm_fs *fs, uint64_t dir) {
    unsigned char *batch = malloc(PAGE);
    if (!batch)
        return NM_FS_E_IO;
    uint64_t status = NM_FS_OK;
    for (bool some = true; some && status == NM_FS_OK;) {
        some = false;
        uint64_t result[2];
        status = nm_fs_request(fs, NM_FS_OP_READDIR, dir, 0, true, result, nullptr);
        if (status != NM_FS_OK)
            break;
        size_t len = result[0] <= PAGE ? (size_t)result[0] : 0;
        memcpy(batch, fs->page, len);
        for (size_t at = 0; at + NM_FS_STAT_FIXED < len && status == NM_FS_OK;) {
            const char *name = (const char *)batch + at + NM_FS_STAT_FIXED;
            const char *end = memchr(name, 0, len - at - NM_FS_STAT_FIXED);
            if (!end) {
                status = NM_FS_E_IO;
                break;
            }
            unsigned kind = batch[at + NM_FS_STAT_KIND_OFFSET];
            at += NM_FS_STAT_FIXED + (((size_t)(end - name) + 8) & ~(size_t)7);
            uint64_t child;
            if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 || (status = walk(fs, dir, name, &child)) != NM_FS_OK)
                continue;
            if (kind == NM_FS_KIND_DIR)
                status = remove_inside(fs, child);
            if (status == NM_FS_OK)
                status = ask(fs, NM_FS_OP_REMOVE, child, 0, nullptr);
            if (status != NM_FS_OK)
                nm_fs_close(fs, child);
            some = true;
        }
    }
    free(batch);
    return status;
}

/* Takes `--yes` out of the arguments. */
static bool confirmed(int *argc, char **argv) {
    for (int i = 0; i < *argc; i++) {
        if (strcmp(argv[i], "--yes") == 0) {
            --*argc;
            memmove(argv + i, argv + i + 1, (size_t)(*argc - i) * sizeof *argv);
            return true;
        }
    }
    return false;
}

/* The id of the last thing removed under the path's name; 0: nothing. */
static uint64_t last_id(struct nm_fs *fs, const char *path) {
    struct path_parts parts;
    struct removed all;
    uint64_t dir, id = 0;
    if (fs_split_path(path, &parts) != NM_FS_OK || fs_open_parent(fs, path, parts, &dir) != NM_FS_OK)
        return 0;
    if (load_removed(fs, dir, &all) == NM_FS_OK) {
        const struct nm_fs_trash_row *row = last_removed(&all, parts.name, 0);
        id = row ? row->id : 0;
        free(all.rows);
    }
    nm_fs_close(fs, dir);
    return id;
}

int dlt(struct pad *out, int argc, char **argv) {
    bool yes = confirmed(&argc, argv);
    if (argc != 1 || argv[0][0] == '-')
        return fs_usage(out, "dlt [--yes] DIRECTORY");
    struct nm_fs fs;
    if (fs_connect(&fs, out, "dlt") != 0)
        return 1;
    uint64_t dir;
    uint64_t status = fs_open(&fs, argv[0], strlen(argv[0]), &dir);
    if (status == NM_FS_OK) {
        unsigned kind;
        status = nm_fs_kind(&fs, dir, &kind);
        if (status == NM_FS_OK && kind != NM_FS_KIND_DIR)
            status = NM_FS_E_NOT_DIR;
        if (status == NM_FS_OK)
            status = ask(&fs, NM_FS_OP_REMOVE, dir, 0, nullptr);
        if (status == NM_FS_E_DIR_NOT_EMPTY) {
            uint64_t history[2];
            bool kept = ask(&fs, NM_FS_OP_HISTORY, dir, NM_FS_HISTORY_ASK, history) == NM_FS_OK && history[1];
            if (!kept && !yes) {
                pad_text(out, PAD_ERROR, "dlt: %s is not empty and has no history: this DESTROYS all that is in it;"
                                         " repeat with --yes to confirm", argv[0]);
                nm_fs_close(&fs, dir);
                nm_fs_disconnect(&fs);
                return 1;
            }
            uint64_t before = kept ? last_id(&fs, argv[0]) : 0;
            status = ask(&fs, NM_FS_OP_REMOVE_TREE, dir, 0, nullptr);
            if (status == NM_FS_E_UNSUPPORTED && (status = remove_inside(&fs, dir)) == NM_FS_OK)
                status = ask(&fs, NM_FS_OP_REMOVE, dir, 0, nullptr);
            /* The rule says it stays; a full volume lets go of it instead. */
            if (status == NM_FS_OK && kept) {
                uint64_t id = last_id(&fs, argv[0]);
                if (id && id != before)
                    pad_text(out, PAD_NORMAL, "%s is in the trash (undel brings it back)", argv[0]);
                else
                    pad_text(out, PAD_ERROR, "dlt: %s: there was no room to keep it, it is gone", argv[0]);
            }
        }
        if (status != NM_FS_OK)
            nm_fs_close(&fs, dir);
    }
    nm_fs_disconnect(&fs);
    if (status == NM_FS_E_DIR_NOT_EMPTY) {
        pad_text(out, PAD_ERROR, "dlt: %s: something in it is not yours to remove", argv[0]);
        return 1;
    }
    return fs_report(out, "dlt", argv[0], status);
}

/* `name;12`, `name;-1`, `name;label`: the state's row, never the present. */
static const struct nm_fs_version_row *find_state(const struct states *all, const char *named) {
    uint64_t value;
    size_t old = all->len - 1;
    if (named[0] == '-')
        return number(named + 1, &value) && value && value <= old ? &all->rows[old - (size_t)value] : nullptr;
    bool by_number = number(named, &value);
    for (size_t i = 0; i < old; i++) {
        const struct nm_fs_version_row *row = &all->rows[i];
        if (by_number ? row->no == value
                      : named[0] && strlen(named) <= sizeof row->label &&
                            strncmp((const char *)row->label, named, sizeof row->label) == 0)
            return row;
    }
    return nullptr;
}

/* One state, or without a name all that are not kept. */
static uint64_t purge_states(struct pad *out, struct nm_fs *fs, const char *path, bool yes, bool *refused) {
    const char *slash = strrchr(path, '/'), *named = strrchr(slash ? slash : path, ';');
    size_t len = named ? (size_t)(named - path) : strlen(path);
    uint64_t file, status = fs_open(fs, path, len, &file);
    if (status != NM_FS_OK)
        return status;
    struct states all;
    status = load_states(fs, file, &all);
    const struct nm_fs_version_row *row = nullptr;
    if (status == NM_FS_OK && named && !(row = find_state(&all, named + 1)))
        status = NM_FS_E_NOT_FOUND;
    if (status == NM_FS_OK && !yes) {
        size_t count = 0;
        for (size_t i = 0; i + 1 < all.len; i++)
            count += !(all.rows[i].flags & NM_FS_VERSION_KEPT);
        char saved[24];
        if (row)
            pad_text(out, PAD_ERROR, "purge: this DESTROYS state %u of %.*s, saved %s; repeat with --yes to confirm",
                     (unsigned)row->no, (int)len, path, when(saved, row->mtime_ms));
        else if (count)
            pad_text(out, PAD_ERROR, "purge: this DESTROYS %zu old states of %s; repeat with --yes to confirm", count, path);
        else
            pad_text(out, PAD_NORMAL, "%s has no old states but the kept ones", path);
        *refused = row || count;
    } else if (status == NM_FS_OK && row) {
        if (row->flags & NM_FS_VERSION_KEPT)
            status = ask(fs, NM_FS_OP_DROP, file, NM_FS_DROP_UNKEEP | row->no, nullptr);
        if (status == NM_FS_OK)
            status = ask(fs, NM_FS_OP_DROP, file, row->no, nullptr);
    } else if (status == NM_FS_OK) {
        uint64_t result[2] = {1, 0};
        while (status == NM_FS_OK && result[0])
            status = ask(fs, NM_FS_OP_DROP, file, 0, result);
        free(all.rows);
        all.rows = nullptr;
        if (status == NM_FS_OK && (status = load_states(fs, file, &all)) == NM_FS_OK && all.len > 1)
            pad_text(out, PAD_NORMAL, "%s: %zu old states stay: the kept ones and what holds them", path, all.len - 1);
    }
    free(all.rows);
    nm_fs_close(fs, file);
    return status;
}

/* What was removed from `dir`: under `name` (with `id` that one alone), or
 * without a name all of it. */
static uint64_t purge_removed(struct pad *out, struct nm_fs *fs, uint64_t dir, const char *name, uint64_t id, bool yes,
                              bool *refused) {
    struct removed all;
    uint64_t status = load_removed(fs, dir, &all);
    size_t count = 0;
    for (size_t i = 0; i < all.len && status == NM_FS_OK; i++) {
        const struct nm_fs_trash_row *row = &all.rows[i];
        if ((name && strcmp((const char *)row->name, name) != 0) || (id && row->id != id))
            continue;
        count++;
        if (!yes) {
            char at[24];
            pad_text(out, PAD_NORMAL, "%s, removed %s", (const char *)row->name, when(at, row->time_ms));
        } else {
            status = ask(fs, NM_FS_OP_PURGE, dir, row->id, nullptr);
        }
    }
    free(all.rows);
    if (status == NM_FS_OK && !count && name)
        return NM_FS_E_NOT_FOUND;
    if (status == NM_FS_OK && count && !yes) {
        pad_text(out, PAD_ERROR, "purge: this DESTROYS %zu removed %s; repeat with --yes to confirm", count,
                 count == 1 ? "entry" : "entries");
        *refused = true;
    }
    return status;
}

int purge(struct pad *out, int argc, char **argv) {
    static const char *const syntax =
        "purge [--yes] FILE[;STATE] | purge [--yes] -t PATH [-i ID] | purge [--yes] -a DIRECTORY";
    bool yes = confirmed(&argc, argv), refused = false;
    uint64_t id = 0;
    char what = argc && argv[0][0] == '-' ? argv[0][1] : 0;
    if (what && (strlen(argv[0]) != 2 || !strchr("ta", what)))
        return fs_usage(out, syntax);
    if (what)
        argc--, argv++;
    if (what == 't' && argc == 3 && strcmp(argv[1], "-i") == 0 && number(argv[2], &id) && id)
        argc = 1;
    if (argc != 1)
        return fs_usage(out, syntax);
    const char *path = argv[0];
    struct nm_fs fs;
    if (fs_connect(&fs, out, "purge") != 0)
        return 1;
    uint64_t status, dir;
    if (!what) {
        status = purge_states(out, &fs, path, yes, &refused);
    } else {
        struct path_parts parts = {0};
        status = what == 'a' ? fs_open(&fs, path, strlen(path), &dir) : fs_split_path(path, &parts);
        if (status == NM_FS_OK && what == 't')
            status = fs_open_parent(&fs, path, parts, &dir);
        if (status == NM_FS_OK) {
            status = purge_removed(out, &fs, dir, parts.name, id, yes, &refused);
            nm_fs_close(&fs, dir);
        }
    }
    nm_fs_disconnect(&fs);
    if (status == NM_FS_E_DIR_NOT_EMPTY) {
        pad_text(out, PAD_ERROR, "purge: %s: something in it is not yours to destroy", path);
        return 1;
    }
    return refused ? 1 : fs_report(out, "purge", path, status);
}

/* ---- hist ----------------------------------------------------------- */

int hist(struct pad *out, int argc, char **argv) {
    static const char *const words[] = {[NM_FS_HISTORY_ON] = "on", [NM_FS_HISTORY_OFF] = "off", [NM_FS_HISTORY_INHERIT] = "inherit"};
    uint64_t rule = NM_FS_HISTORY_ASK;
    for (uint64_t i = NM_FS_HISTORY_ON; argc && !rule && i <= NM_FS_HISTORY_INHERIT; i++)
        rule = strcmp(argv[0], words[i]) == 0 ? i : NM_FS_HISTORY_ASK;
    if (rule)
        argc--, argv++;
    if (argc > 1)
        return fs_usage(out, "hist [on|off|inherit] [PATH]");
    const char *path = argc ? argv[0] : ".";
    struct nm_fs fs;
    if (fs_connect(&fs, out, "hist") != 0)
        return 1;
    uint64_t file;
    uint64_t status = fs_open(&fs, path, strlen(path), &file);
    if (status == NM_FS_OK) {
        uint64_t result[2];
        status = ask(&fs, NM_FS_OP_HISTORY, file, rule, result);
        nm_fs_close(&fs, file);
        if (status == NM_FS_OK)
            pad_text(out, PAD_NORMAL, "%s: history is %skept (%s)", path, result[1] ? "" : "not ",
                     result[0] == NM_FS_HISTORY_ON    ? "switched on here"
                     : result[0] == NM_FS_HISTORY_OFF ? "switched off here"
                                                      : "as in the directory above");
    }
    nm_fs_disconnect(&fs);
    if (status == NM_FS_E_UNSUPPORTED) {
        pad_text(out, PAD_NORMAL, "%s: this file system keeps no history", path);
        return rule ? 1 : 0;
    }
    return fs_report(out, "hist", path, status);
}
