/* salvol and invol: the volumes of removable and secondary disks, over the
 * file server's media words (include/proto/fs.nidl; the manifest grants "media").
 *
 *   salvol                        list the volumes
 *   salvol [-p|-a] NAME           check a volume (HLFS): -p reads every page,
 *                                 -a also reconciles the block allocator
 *   invol --yes NAME [ENGINE [LABEL]]   format a volume: ENGINE is hlfs
 *                                 (default), fat or exfat; ERASES the volume
 *
 * Both work on volumes that are not mounted: this badge cannot eject or
 * mount (the storage supervisor's words), so a mounted volume answers
 * "busy". The check runs inside the file server and holds it while it
 * reads, so level -a on a big volume pauses other clients. */
#include "utils.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/proto/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Clear of the pad ring and the process manager's. */
#define MEDIA_RING_VA UINT64_C(0x650000000000)
#define MEDIA_FRAME_VA UINT64_C(0x650000100000)

#define VOLUMES_MAX 32

static const char *status_text(int64_t s) {
    switch ((uint64_t)s) {
    case NM_FS_E_NOT_FOUND: return "no such volume";
    case NM_FS_E_BUSY: return "the volume is mounted or in use; it must be ejected first (by the storage supervisor)";
    case NM_FS_E_READ_ONLY: return "the disk is read-only";
    case NM_FS_E_PERM: return "not permitted";
    case NM_FS_E_UNSUPPORTED: return "unsupported here (the check knows HLFS only)";
    case NM_FS_E_BAD_PATH: return "a malformed argument (label, level)";
    case NM_FS_E_IO: return "the disk failed";
    case NM_FS_E_BAD_OPCODE: return "the file server does not speak this word (too old)";
    default: return "the file server refused";
    }
}

static int connect_media(struct nm_session *s, struct pad *out, const char *cmd) {
    if (nm_media_open(s, MEDIA_RING_VA) != 0) {
        pad_text(out, PAD_ERROR, "%s: no media door (the manifest grants service \"media\")", cmd);
        return -1;
    }
    return 0;
}

/* Every volume, in the server's order. 0, or the failing status. */
static int64_t list_volumes(struct nm_session *s, struct nm_fs_media_row *rows, unsigned max, unsigned *count) {
    uint64_t cursor = 0;
    *count = 0;
    for (unsigned guard = 0; guard < max; guard++) {
        uint8_t frame[NM_FS_MEDIA_ROW_LEN];
        uint64_t out[2] = {0, 0};
        int64_t st = nm_media_call(s, NM_FS_OP_MEDIA_LIST, cursor, 0, frame, sizeof frame, MEDIA_FRAME_VA, out);
        if (st == (int64_t)NM_FS_E_NOT_FOUND && cursor == 0)
            return 0; /* no volumes at all */
        if (st != (int64_t)NM_FS_OK)
            return st < 0 ? -1 : st;
        if (!nm_fs_media_row_decode(&rows[*count], frame, sizeof frame))
            return -1;
        (*count)++;
        cursor = out[0];
        if (cursor == 0)
            return 0;
    }
    return 0;
}

static const char *row_name(const struct nm_fs_media_row *row, char *buf, size_t cap) {
    size_t n = 0;
    while (n < sizeof row->name && row->name[n] && n + 1 < cap) {
        buf[n] = (char)row->name[n];
        n++;
    }
    buf[n] = 0;
    return buf;
}

static const struct nm_fs_media_row *find_volume(const struct nm_fs_media_row *rows, unsigned count, const char *name) {
    char text[65];
    for (unsigned i = 0; i < count; i++) {
        if (strcmp(row_name(&rows[i], text, sizeof text), name) == 0)
            return &rows[i];
    }
    return nullptr;
}

static int fail(struct pad *out, const char *cmd, int64_t status) {
    if (status < 0)
        pad_text(out, PAD_ERROR, "%s: the file server did not answer", cmd);
    else
        pad_text(out, PAD_ERROR, "%s: %s", cmd, status_text(status));
    return 1;
}

static void list_to_pad(struct pad *out, const struct nm_fs_media_row *rows, unsigned count) {
    if (count == 0) {
        pad_text(out, PAD_NORMAL, "no volumes");
        return;
    }
    for (unsigned i = 0; i < count; i++) {
        char name[65];
        pad_text(out, PAD_NORMAL, "%-16s %10llu KiB  %s%s", row_name(&rows[i], name, sizeof name),
                 (unsigned long long)(rows[i].bytes >> 10), (rows[i].flags & NM_FS_ROW_MOUNTED) ? "mounted" : "idle",
                 (rows[i].flags & NM_FS_ROW_READ_ONLY) ? " ro" : "");
    }
}

int salvol(struct pad *out, int argc, char **argv) {
    uint64_t level = NM_FS_FSCK_STRUCTURE;
    const char *name = nullptr;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && level < NM_FS_FSCK_PAGES)
            level = NM_FS_FSCK_PAGES;
        else if (strcmp(argv[i], "-a") == 0)
            level = NM_FS_FSCK_ALLOCATOR;
        else if (argv[i][0] != '-' && !name)
            name = argv[i];
        else {
            pad_text(out, PAD_ERROR, "usage: salvol [-p|-a] [VOLUME]");
            return 2;
        }
    }
    struct nm_session s;
    if (connect_media(&s, out, "salvol") != 0)
        return 1;
    struct nm_fs_media_row rows[VOLUMES_MAX];
    unsigned count;
    int64_t st = list_volumes(&s, rows, VOLUMES_MAX, &count);
    int rc = 0;
    if (st != 0) {
        rc = fail(out, "salvol", st);
    } else if (!name) {
        list_to_pad(out, rows, count);
    } else {
        const struct nm_fs_media_row *row = find_volume(rows, count, name);
        uint8_t frame[NM_FS_FSCK_FRAME_LEN];
        uint64_t reply[2];
        if (!row) {
            pad_text(out, PAD_ERROR, "salvol: %s: no such volume", name);
            rc = 1;
        } else if ((st = nm_media_call(&s, NM_FS_OP_FSCK, row->media_id, (uint64_t)row->partition | level << 32, frame,
                                       sizeof frame, MEDIA_FRAME_VA, reply)) != (int64_t)NM_FS_OK) {
            rc = fail(out, "salvol", st);
        } else {
            struct nm_fs_fsck_frame report;
            if (!nm_fs_fsck_frame_decode(&report, frame, sizeof frame)) {
                pad_text(out, PAD_ERROR, "salvol: a malformed report");
                rc = 1;
            } else {
                size_t len = report.text_len < sizeof report.text ? report.text_len : sizeof report.text;
                const char *text = (const char *)report.text;
                for (size_t at = 0; at < len;) {
                    size_t end = at;
                    while (end < len && text[end] != '\n')
                        end++;
                    pad_text(out, PAD_ERROR, "%.*s", (int)(end - at), text + at);
                    at = end + 1;
                }
                pad_text(out, report.issues ? PAD_ERROR : PAD_NORMAL,
                         "%s: %s - %llu objects, %llu pages ok, %llu bad, %llu unaccounted blocks", name,
                         report.issues ? "DAMAGED" : "clean", (unsigned long long)report.objects,
                         (unsigned long long)report.pages_ok, (unsigned long long)report.pages_bad,
                         (unsigned long long)report.unaccounted_blocks);
                rc = report.issues ? 1 : 0;
            }
        }
    }
    nm_session_close(&s);
    return rc;
}

static int engine_of(const char *word, uint64_t *engine) {
    if (strcmp(word, "hlfs") == 0)
        *engine = NM_FS_FORMAT_HLFS;
    else if (strcmp(word, "fat") == 0)
        *engine = NM_FS_FORMAT_FAT;
    else if (strcmp(word, "exfat") == 0)
        *engine = NM_FS_FORMAT_EXFAT;
    else
        return -1;
    return 0;
}

int invol(struct pad *out, int argc, char **argv) {
    bool yes = false;
    const char *words[3] = {nullptr, nullptr, nullptr};
    unsigned n = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--yes") == 0)
            yes = true;
        else if (n < 3)
            words[n++] = argv[i];
        else
            n = 4;
    }
    uint64_t engine = NM_FS_FORMAT_HLFS;
    if (n == 0 || n > 3 || (words[1] && engine_of(words[1], &engine) != 0)) {
        pad_text(out, PAD_ERROR, "usage: invol --yes VOLUME [hlfs|fat|exfat [LABEL]]");
        return 2;
    }
    if (!yes) {
        pad_text(out, PAD_ERROR, "invol: this ERASES %s; repeat with --yes to confirm", words[0]);
        return 2;
    }
    struct nm_fs_format_frame f;
    memset(&f, 0, sizeof f);
    if (words[2]) {
        size_t len = strlen(words[2]);
        if (len >= sizeof f.label) {
            pad_text(out, PAD_ERROR, "invol: the label is longer than %u bytes", (unsigned)(sizeof f.label - 1));
            return 2;
        }
        memcpy(f.label, words[2], len);
    }
    /* A fresh volume id from the kernel's generator; all zero is refused. */
    for (unsigned tries = 0;; tries++) {
        if (tries == 4 || nomad_random(f.uuid, sizeof f.uuid) != (int64_t)sizeof f.uuid) {
            pad_text(out, PAD_ERROR, "invol: no randomness for the volume id");
            return 1;
        }
        bool zero = true;
        for (size_t i = 0; i < sizeof f.uuid; i++)
            zero = zero && f.uuid[i] == 0;
        if (!zero)
            break;
    }
    struct nm_session s;
    if (connect_media(&s, out, "invol") != 0)
        return 1;
    struct nm_fs_media_row rows[VOLUMES_MAX];
    unsigned count;
    int64_t st = list_volumes(&s, rows, VOLUMES_MAX, &count);
    int rc = 0;
    const struct nm_fs_media_row *row = st == 0 ? find_volume(rows, count, words[0]) : nullptr;
    if (st != 0) {
        rc = fail(out, "invol", st);
    } else if (!row) {
        pad_text(out, PAD_ERROR, "invol: %s: no such volume", words[0]);
        rc = 1;
    } else {
        f.partition = row->partition;
        uint8_t frame[NM_FS_FORMAT_FRAME_LEN];
        uint64_t reply[2];
        if (nm_fs_format_frame_encode(&f, frame, sizeof frame) != sizeof frame) {
            rc = 1;
        } else if ((st = nm_media_call(&s, NM_FS_OP_FORMAT, row->media_id, engine, frame, sizeof frame, MEDIA_FRAME_VA,
                                       reply)) != (int64_t)NM_FS_OK) {
            rc = fail(out, "invol", st);
        } else {
            pad_text(out, PAD_NORMAL, "%s: formatted (%s)", words[0], words[1] ? words[1] : "hlfs");
        }
    }
    nm_session_close(&s);
    return rc;
}

int part(struct pad *out, int argc, char **argv) {
    if (argc < 1 || argc > 2 || strcmp(argv[0], "list") != 0) {
        pad_text(out, PAD_ERROR, "usage: part list [VOLUME]");
        return 2;
    }
    struct nm_session session;
    if (connect_media(&session, out, "part") != 0)
        return 1;

    struct nm_fs_media_row rows[VOLUMES_MAX];
    unsigned count;
    int64_t status = list_volumes(&session, rows, VOLUMES_MAX, &count);
    nm_session_close(&session);
    if (status != 0)
        return fail(out, "part", status);

    uint64_t media_id = 0;
    if (argc == 2) {
        const struct nm_fs_media_row *disk = find_volume(rows, count, argv[1]);
        if (!disk)
            return fail(out, "part", NM_FS_E_NOT_FOUND);
        media_id = disk->media_id;
    }

    for (unsigned i = 0; i < count; ++i) {
        if (argc == 2 && rows[i].media_id != media_id)
            continue;
        char name[65];
        pad_text(out, PAD_NORMAL, "%-16s %5u %14llu B  %s%s",
                 row_name(&rows[i], name, sizeof name), (unsigned)rows[i].partition,
                 (unsigned long long)rows[i].bytes,
                 (rows[i].flags & NM_FS_ROW_MOUNTED) ? "mounted" : "idle",
                 (rows[i].flags & NM_FS_ROW_READ_ONLY) ? " ro" : "");
    }
    return 0;
}
