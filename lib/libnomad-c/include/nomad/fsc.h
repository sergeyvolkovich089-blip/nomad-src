/* nomad/fsc.h: a native program's file client (include/proto/fs.nidl, the
 * fsfile.h words) without libposix. One session over the tranche's fs
 * door; a scratch page carries paths, stat records and small reads.
 *
 * The windows sit at fixed offsets above `va` (the caller's choice):
 * the session ring at va, the scratch page at va + 0x10000, a read
 * window at va + 0x20000, the data area at va + 0x40000 (64 KiB).
 * Target only. */
#ifndef NOMAD_FSC_H
#define NOMAD_FSC_H

#include <nomad/nm.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nm_fs {
    struct nm_session session;
    uint64_t va;
    uint64_t frame;
    unsigned char *page; /* the scratch page */
    /* The bound data area (NM_FS_OP_BIND_DATA): 0 bytes — none (an
     * older server), and file bytes ride the scratch page per call. */
    uint64_t data_frame;
    unsigned char *data;
    size_t data_len;
};

/* Connects over the tranche's fs door. 0, or -1. */
int nm_fs_connect(struct nm_fs *fs, uint64_t va);
/* Connects over `door` (a reference: another session's door, such as
 * the one LOGON gives for a user). 0, or -1. */
int nm_fs_connect_door(struct nm_fs *fs, uint64_t door, uint64_t va);
void nm_fs_disconnect(struct nm_fs *fs);

/* One request; `frame_cap` rides as the page (NM_VOID_CAP: none). The
 * status word (NM_FS_OK...); result[2] and the read window (may be
 * NULL) on success. */
uint64_t nm_fs_request_with(struct nm_fs *fs, uint64_t op, uint64_t a, uint64_t b, uint64_t frame_cap,
                            uint64_t result[2], uint64_t *read_window);
/* The same with the scratch page (`frame`) or none. */
uint64_t nm_fs_request(struct nm_fs *fs, uint64_t op, uint64_t a, uint64_t b, bool frame, uint64_t result[2],
                       uint64_t *read_window);

/* Binds the 64 KiB data area; without it file bytes ride the page. */
void nm_fs_bind_data(struct nm_fs *fs);

void nm_fs_close(struct nm_fs *fs, uint64_t handle);

/* Folds ".", ".." and repeated '/' of an absolute path in place. */
void nm_fs_normalize(char *path);

/* Opens `path` (`len` bytes); a relative path is taken from `wd` (an
 * absolute directory, or NULL for the root). */
uint64_t nm_fs_open(struct nm_fs *fs, const char *wd, const char *path, size_t len, uint64_t *handle);

/* Creates the directory `name` in the directory at `dir` (absolute)
 * with the permission bits `mode`. NM_FS_E_EXISTS when it is there. */
uint64_t nm_fs_mkdir(struct nm_fs *fs, const char *dir, const char *name, unsigned mode);

/* The file's kind (NM_FS_KIND_*). */
uint64_t nm_fs_kind(struct nm_fs *fs, uint64_t handle, unsigned *kind);

/* One page at `offset` into the scratch page; *len its bytes. */
uint64_t nm_fs_read_page(struct nm_fs *fs, uint64_t handle, uint64_t offset, size_t *len);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_FSC_H */
