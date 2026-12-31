/* nomad/install.h: the engine of an installer (the file server's plane at
 * 220, include/proto/fs.nidl). A program whose manifest grants `install`, on an
 * installer's image, lists the disks, lets a person choose a place, and
 * calls nm_install_step until it says that all is done.
 *
 * What is installed lies in /system/install (build/steps.py, install_set):
 *   list        the directories and files of the new system's root volume.
 *               The running system has the same files: they are copied from
 *               it, with their manifests
 *   boot/...    the loader, the kernel, init and the boot pack
 *
 * The loader goes last: a disk without it is not started from, so an
 * installation cut short is only an unfinished one. The next replaces it. */
#ifndef NOMAD_INSTALL_H
#define NOMAD_INSTALL_H

#include <nomad/proto/fs.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NM_INSTALL_ROWS 256
#define NM_INSTALL_PLACES 64
#define NM_INSTALL_PATH 512
#define NM_INSTALL_GONE 16

/* --- Where it can go ---------------------------------------------------- */

enum nm_place_kind {
    NM_PLACE_NOMAD, /* where a Nomad is already, whole or unfinished */
    NM_PLACE_FREE,  /* unused space */
    NM_PLACE_PART,  /* a partition, which is lost */
    NM_PLACE_WHOLE, /* the disk, and all that is on it is lost */
};

struct nm_install_place {
    enum nm_place_kind kind;
    unsigned disk; /* the row of the disk */
    unsigned end;  /* the row after the disk's last */
    unsigned row;  /* the row of the space, or of the first partition replaced */
    uint64_t start, bytes;
    unsigned count;
    struct nm_fs_replaced_part replaced[2];
};

/* The places of at least `least` bytes on the disks `rows` lists, disk by
 * disk, the harmless ones first. How many. */
unsigned nm_install_places(const struct nm_fs_disk_row *rows, unsigned count, uint64_t least,
                           struct nm_install_place *out, unsigned max);

/* A partition for loaders (EFI): the firmware's list may point at it. */
bool nm_install_loaders(const struct nm_fs_disk_row *row);

/* "Windows (NTFS)", "Linux", ...: what a partition holds, for people. */
const char *nm_install_content(const struct nm_fs_disk_row *row);

/* "512 GB", "1.8 TB": as disks are sold. */
void nm_install_size(char *out, size_t cap, uint64_t bytes);

/* What a status of the engine means, for people: "the disk failed". */
const char *nm_install_why(uint64_t status);

/* --- The work ------------------------------------------------------------ */

enum nm_install_stage {
    NM_INSTALL_PLACE,  /* the partitions are made: this one step may take seconds */
    NM_INSTALL_FILES,  /* the system's files */
    NM_INSTALL_BOOT,   /* the kernel and the boot pack */
    NM_INSTALL_LOADER, /* the loader, and everything is written out */
    NM_INSTALL_DONE,
};

/* The calls the engine makes: the system's (nm_install_open) or a test's.
 * Each answers a status of the FS protocol. */
struct nm_install_io {
    void *self;
    uint64_t (*disks)(void *self, uint64_t cursor, struct nm_fs_disk_row *rows, unsigned max, unsigned *count,
                      uint64_t *next);
    uint64_t (*install)(void *self, uint64_t media_id, uint64_t flags, const struct nm_fs_install_frame *frame,
                        uint64_t parts[2]);
    uint64_t (*installed)(void *self, uint64_t media_id);
    uint64_t (*open)(void *self, const char *path, uint64_t *handle);
    uint64_t (*create)(void *self, const char *path, unsigned kind, uint64_t *handle);
    /* One piece at `offset`, forks with the first; *n = 0 at the end. */
    uint64_t (*copy)(void *self, uint64_t from, uint64_t to, uint64_t offset, uint64_t *n);
    uint64_t (*read)(void *self, uint64_t handle, uint64_t offset, void *out, size_t len, size_t *n);
    uint64_t (*write)(void *self, uint64_t handle, uint64_t offset, const void *bytes, size_t len);
    uint64_t (*sync)(void *self, uint64_t handle);
    void (*close)(void *self, uint64_t handle);
    int (*random)(void *self, void *out, size_t len);
};

struct nm_install {
    struct nm_install_io io;
    enum nm_install_stage stage;
    uint64_t done, total; /* bytes, for a progress bar */
    char path[NM_INSTALL_PATH]; /* what is being written, or what failed */
    /* The rest is the engine's own. */
    uint64_t release_len;
    char release[64];
    uint64_t media_id, flags;
    struct nm_fs_install_frame frame;
    int claimed, by_default;
    char volume[2][88]; /* the new volumes in the file tree */
    unsigned gone_count; /* the loaders' partitions this one replaces */
    uint8_t gone[NM_INSTALL_GONE][16];
    uint64_t list, list_at;
    size_t have, used;
    uint64_t from, to, offset, size;
    int copying;
    unsigned file;
    char buf[4096];
};

/* Reads the head of the list. `io` is kept. */
uint64_t nm_install_init(struct nm_install *in, const struct nm_install_io *io);

/* The bytes a place needs at least. */
uint64_t nm_install_least(const struct nm_install *in);

/* All disks. `rows` holds NM_INSTALL_ROWS. */
uint64_t nm_install_disks(struct nm_install *in, struct nm_fs_disk_row *rows, unsigned *count);

/* Settles on a place. Nothing is written before the first step. With
 * `by_default` the machine starts this system unless told otherwise. */
uint64_t nm_install_choose(struct nm_install *in, const struct nm_fs_disk_row *rows, const struct nm_install_place *place,
                           int by_default);

/* One piece of the work. NM_FS_OK: go on until `stage` is NM_INSTALL_DONE.
 * Anything else ends it: `stage` and `path` say where, the disk is let go. */
uint64_t nm_install_step(struct nm_install *in);

/* Lets an unfinished installation go. The others' partitions are whole, the
 * place itself is what it became. */
void nm_install_abandon(struct nm_install *in);

/* --- On Nomad ------------------------------------------------------------ */

/* The system's calls; takes 0x100000 bytes of addresses at `va`. 0, or -1:
 * this program was not granted the right, or this is no installer's image. */
int nm_install_system(struct nm_install_io *io, uint64_t va);
void nm_install_system_close(struct nm_install_io *io);

/* --- Inside, for the tests ------------------------------------------------ */

/* Where in the boot pack the text of `fs.root.guid` lies: 36 characters.
 * `read` answers `len` bytes at `at`, or not 0. 0, or -1: no such pack. */
int nm_install_find_guid(int (*read)(void *ctx, uint64_t at, void *out, size_t len), void *ctx, uint64_t *at);

/* The 16 bytes of a GUID as they lie on a disk, as text (and a NUL). */
void nm_install_guid_text(char out[37], const uint8_t guid[16]);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_INSTALL_H */
