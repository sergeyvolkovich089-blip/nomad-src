#ifndef NOMAD_UTILS_FILES_H
#define NOMAD_UTILS_FILES_H

/* What the file commands share (files.c). */

#include <nomad/fsc.h>
#include <stddef.h>
#include <stdint.h>

struct pad;

struct path_parts {
    size_t parent_len;
    const char *name;
};

/* Says what went wrong, if anything did: the command's exit code. */
int fs_report(struct pad *out, const char *cmd, const char *path, uint64_t status);
int fs_usage(struct pad *out, const char *syntax);
/* 0, or 1 when it is refused (and said so). */
int fs_connect(struct nm_fs *fs, struct pad *out, const char *cmd);

/* Paths start at the session root. A relative path is taken from the
 * working directory the launcher passed in PWD (the root without one). */
uint64_t fs_open(struct nm_fs *fs, const char *path, size_t len, uint64_t *handle);
bool fs_valid_name(const char *name);
uint64_t fs_split_path(const char *path, struct path_parts *parts);
uint64_t fs_open_parent(struct nm_fs *fs, const char *path, struct path_parts parts, uint64_t *handle);

#endif
