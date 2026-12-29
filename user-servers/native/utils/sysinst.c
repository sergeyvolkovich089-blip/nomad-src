/* sysinst: puts this system on a disk, from an installer's image.
 *
 *   sysinst                    the places it could go to, numbered
 *   sysinst --yes N [--last]   install to place N. What is there is LOST; the
 *                              listing says what. The machine starts Nomad
 *                              from then on; --last: only when asked to
 *
 * The same engine as the window's (libinstall). */
#include "utils.h"

#include <nomad/install.h>
#include <nomad/pad.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VA UINT64_C(0x650000000000)

static const char *why(uint64_t status) {
    switch (status) {
    case NM_FS_E_NOT_FOUND: return "it is not there any more (has the disk changed?)";
    case NM_FS_E_BUSY: return "the disk is in use: close what has its files open";
    case NM_FS_E_READ_ONLY: return "the disk cannot be written, or this system runs from it";
    case NM_FS_E_PERM: return "not permitted";
    case NM_FS_E_NOSPC: return "too little space";
    case NM_FS_E_UNSUPPORTED: return "the installer's files are damaged, or the disk's table is";
    case NM_FS_E_IO: return "the disk failed";
    default: return "the file server refused";
    }
}

static struct nm_install engine;
static struct nm_fs_disk_row rows[NM_INSTALL_ROWS];
static struct nm_install_place places[NM_INSTALL_PLACES];

static void show(struct pad *out, unsigned n, const struct nm_install_place *place) {
    const struct nm_fs_disk_row *row = &rows[place->row];
    char size[16];
    nm_install_size(size, sizeof size, place->bytes);
    switch (place->kind) {
    case NM_PLACE_NOMAD:
        pad_text(out, PAD_NORMAL, "  %2u  %8s  the Nomad that is there; its files are LOST", n, size);
        break;
    case NM_PLACE_FREE:
        pad_text(out, PAD_NORMAL, "  %2u  %8s  unused space; nothing is lost", n, size);
        break;
    case NM_PLACE_PART:
        pad_text(out, PAD_NORMAL, "  %2u  %8s  partition %u, %.*s: %s; LOST", n, size, (unsigned)row->partition,
                 (int)sizeof row->name, (const char *)row->name, nm_install_content(row));
        break;
    case NM_PLACE_WHOLE:
        pad_text(out, PAD_NORMAL, "  %2u  %8s  the whole disk; everything on it is LOST", n, size);
    }
}

static void list(struct pad *out, unsigned count, unsigned n) {
    unsigned at = 0;
    for (unsigned i = 0; i < count; i++) {
        const struct nm_fs_disk_row *disk = &rows[i];
        if (disk->kind != NM_FS_DISK_WHOLE)
            continue;
        char size[16];
        nm_install_size(size, sizeof size, disk->bytes);
        pad_text(out, PAD_STRONG, "%.*s  %s%s", (int)sizeof disk->name, (const char *)disk->name, size,
                 disk->flags & NM_FS_DISK_IN_USE      ? "  (this system runs from it)"
                 : disk->flags & NM_FS_DISK_READ_ONLY ? "  (read-only)"
                                                      : "");
        for (; at < n && places[at].disk == i; at++)
            show(out, at + 1, &places[at]);
    }
    if (n == 0)
        pad_text(out, PAD_NORMAL, "There is no place of the size it needs.");
}

static int install(struct pad *out, const struct nm_install_place *place, int by_default) {
    static const char *const stages[] = {"making the partitions", "the system's files", "the kernel", "the loader"};
    uint64_t status = nm_install_choose(&engine, rows, place, by_default);
    enum nm_install_stage said = NM_INSTALL_DONE;
    while (status == NM_FS_OK && engine.stage != NM_INSTALL_DONE) {
        if (engine.stage != said) {
            said = engine.stage;
            pad_text(out, PAD_NORMAL, "%s...", stages[said]);
            (void)fflush(stdout);
        }
        status = nm_install_step(&engine);
    }
    if (status != NM_FS_OK) {
        pad_text(out, PAD_ERROR, "sysinst: %s: %s (%llu)", engine.path, why(status),
                 (unsigned long long)status);
        return 1;
    }
    pad_text(out, PAD_NORMAL, "Done. Restart the machine and leave the stick in: it enters");
    pad_text(out, PAD_NORMAL, "the new system in the machine's list and starts it.");
    return 0;
}

int sysinst(struct pad *out, int argc, char **argv) {
    unsigned long wanted = 0;
    bool yes = false, last = false, bad = false;
    for (int i = 0; i < argc; i++) {
        char *end;
        if (strcmp(argv[i], "--yes") == 0)
            yes = true;
        else if (strcmp(argv[i], "--last") == 0)
            last = true;
        else if (wanted == 0 && (wanted = strtoul(argv[i], &end, 10)) != 0 && !*end)
            continue;
        else
            bad = true;
    }
    if (bad || (yes && wanted == 0) || (last && !yes)) {
        pad_text(out, PAD_ERROR, "usage: sysinst [--yes PLACE [--last]]");
        return 2;
    }
    if (wanted && !yes) {
        pad_text(out, PAD_ERROR, "sysinst: what is at place %lu may be LOST; repeat with --yes to confirm", wanted);
        return 2;
    }
    struct nm_install_io io;
    if (nm_install_system(&io, VA) != 0) {
        pad_text(out, PAD_ERROR, "sysinst: this is not an installer's system");
        return 1;
    }
    int rc = 1;
    unsigned count = 0;
    uint64_t status = nm_install_init(&engine, &io);
    if (status == NM_FS_OK)
        status = nm_install_disks(&engine, rows, &count);
    if (status != NM_FS_OK) {
        pad_text(out, PAD_ERROR, "sysinst: %s: %s (%llu)", engine.path, why(status),
                 (unsigned long long)status);
    } else {
        unsigned n = nm_install_places(rows, count, nm_install_least(&engine), places, NM_INSTALL_PLACES);
        if (!wanted) {
            list(out, count, n);
            rc = 0;
        } else if (wanted > n) {
            pad_text(out, PAD_ERROR, "sysinst: there is no place %lu", wanted);
        } else {
            rc = install(out, &places[wanted - 1], !last);
        }
    }
    nm_install_abandon(&engine);
    nm_install_system_close(&io);
    return rc;
}
