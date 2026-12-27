/* Reserved native libc/runtime ABI. Not POSIX file descriptors.
 * All functions return an errno value (0 on success); handles belong to
 * the calling process's libc FS session. */
#ifndef NOMAD_NATIVE_FS_H
#define NOMAD_NATIVE_FS_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
struct nm_native_attr {
    uint64_t mode, uid, gid, nlink;
    uint64_t atime_sec, atime_nsec, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    uint64_t size, ino, dev; /* backing identity (session-local) */
};
struct nm_native_space { uint64_t block_size, total, free, nodes, nodes_free; };
int __nomad_fs_lookup(const char *, int follow, uint64_t *);
int __nomad_fs_child(uint64_t, const char *, uint64_t *);
/* Consumes the handle even on failure. */
int __nomad_fs_unlink(uint64_t, int directory);
int __nomad_fs_open(const char *, int create, uint64_t mode, uint64_t *);
/* The same with a choice of what must or must not be there already. */
#define NM_NATIVE_CREATE 1 /* make the file if it is missing */
#define NM_NATIVE_NEW    2 /* with CREATE: EEXIST if it is not */
#define NM_NATIVE_EMPTY  4 /* cut an existing file to nothing */
int __nomad_fs_open_how(const char *, unsigned how, uint64_t mode, uint64_t *);
/* Bytes at an offset: a handle has no position. *done tells how many were
 * moved, also on an error; a read that moved less met the end of the file. */
int __nomad_fs_read(uint64_t, uint64_t offset, void *, size_t, size_t *done);
int __nomad_fs_write(uint64_t, uint64_t offset, const void *, size_t, size_t *done);
int __nomad_fs_close(uint64_t);
int __nomad_fs_attr(uint64_t, struct nm_native_attr *);
int __nomad_fs_mode(uint64_t, uint64_t);
int __nomad_fs_times(uint64_t, const uint64_t[4]);
int __nomad_fs_resize(uint64_t, uint64_t);
int __nomad_fs_space(uint64_t, struct nm_native_space *);
int __nomad_fs_create(const char *, unsigned kind, const char *target, uint64_t mode);
int __nomad_fs_link(const char *, const char *);
int __nomad_fs_remove(const char *, int directory);
int __nomad_fs_rename(const char *, const char *);
int __nomad_fs_readlink(const char *, char *, size_t, size_t *);
int __nomad_fs_canonical(const char *, char *, size_t);
int __nomad_fs_getcwd(char *, size_t);
int __nomad_fs_chdir(const char *);
int __nomad_fs_readdir(uint64_t, uint64_t, void *, size_t *, uint64_t *);
int __nomad_fs_copy(uint64_t, uint64_t, uint64_t);
#ifdef __cplusplus
}
#endif
#endif
