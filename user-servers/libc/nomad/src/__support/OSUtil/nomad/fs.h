//===-- nomad system layer: the FS client ----------------------*- C++ -*-===//
//
// libc's own client of the FS service: one session (connected on first
// use), shared by ISO C file functions and native language runtimes. Every call
// returns 0 or an errno value; the client serializes its callers.
//
// Paths: relative paths start at the process cwd (initially root);
// components are resolved in traversal order, with bounded symlink hops.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIBC_SRC___SUPPORT_OSUTIL_NOMAD_FS_H
#define LLVM_LIBC_SRC___SUPPORT_OSUTIL_NOMAD_FS_H

#include "src/__support/macros/config.h"

#include <stddef.h>
#include <stdint.h>

namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {

struct OpenHow {
  bool create;    // create when missing
  bool exclusive; // with create: refuse when present
  bool truncate;  // cut to zero length when present
  uint64_t mode = UINT64_MAX; // optional permissions for a newly created file
};

// Opens a regular file; `size` gets its length.
int fs_open(const char *path, OpenHow how, uint64_t *handle, uint64_t *size);

// Reads up to `n` bytes at `offset`; `*got` < n only at end of file.
int fs_read(uint64_t handle, uint64_t offset, void *buf, size_t n,
            size_t *got);

// Writes all `n` bytes at `offset` unless an error stops it; `*put` is
// the count written.
int fs_write(uint64_t handle, uint64_t offset, const void *buf, size_t n,
             size_t *put);

int fs_size(uint64_t handle, uint64_t *size);
int fs_close(uint64_t handle);
int fs_remove(const char *path, bool allow_directory = true, bool require_directory = false);
int fs_rename(const char *from, const char *to);

} // namespace nomad_os
} // namespace LIBC_NAMESPACE_DECL

#endif // LLVM_LIBC_SRC___SUPPORT_OSUTIL_NOMAD_FS_H
