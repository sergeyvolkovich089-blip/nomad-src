/* Files are not mapped: every caller in LLVM reads or writes the file
 * itself when mmap fails. */
#pragma once
#include "../nomad-sys.h"
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_FAILED ((void *)-1)
#define MS_SYNC 4
#define POSIX_MADV_RANDOM 1
#define POSIX_MADV_WILLNEED 3
#define POSIX_MADV_DONTNEED 4
static inline void *mmap(void *at, size_t n, int prot, int flags, int fd, off_t offset) {
  (void)at, (void)n, (void)prot, (void)flags, (void)fd, (void)offset;
  errno = ENODEV;
  return MAP_FAILED;
}
static inline int munmap(void *at, size_t n) { return (void)at, (void)n, 0; }
static inline int msync(void *at, size_t n, int flags) { return (void)at, (void)n, (void)flags, 0; }
static inline int posix_madvise(void *at, size_t n, int advice) { return (void)at, (void)n, (void)advice, 0; }
