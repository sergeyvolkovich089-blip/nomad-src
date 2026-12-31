#pragma once
// Private source-level adapter to libc++'s existing filesystem algorithms.
// These names never leave this directory's compilation units as POSIX ABI.
// Native handles, not a process POSIX descriptor table.
#include <nomad/native-fs.h>
#include <nomad/fsfile.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>

using mode_t = unsigned;
using ssize_t = long;
#define PATH_MAX 4096
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 2
#define O_NONBLOCK 4
#define O_DIRECTORY 8
#define O_NOFOLLOW 16
#define O_CLOEXEC 32
#define AT_REMOVEDIR 2
#define AT_FDCWD (-1)
#define AT_SYMLINK_NOFOLLOW 1
#define UTIME_OMIT ((1L << 30) - 2)
#define _PC_PATH_MAX 1
#define S_ISREG(m) (((m) & 0170000) == 0100000)
#define S_ISDIR(m) (((m) & 0170000) == 0040000)
#define S_ISLNK(m) (((m) & 0170000) == 0120000)
#define S_ISBLK(m) (((m) & 0170000) == 0060000)
#define S_ISCHR(m) (((m) & 0170000) == 0020000)
#define S_ISFIFO(m) (((m) & 0170000) == 0010000)
#define S_ISSOCK(m) (((m) & 0170000) == 0140000)

struct stat {
  unsigned st_mode;
  uint64_t st_dev, st_ino, st_nlink, st_size;
  timespec st_atim, st_mtim;
};
struct statvfs { uint64_t f_frsize, f_blocks, f_bfree, f_bavail; };
struct timeval { time_t tv_sec; long tv_usec; };

static inline int nm_result(int e) {
  if (e) { errno = e; return -1; }
  return 0;
}
static inline int nm_fstat(uint64_t h, struct stat *s) {
  nm_native_attr a;
  if (int e = __nomad_fs_attr(h, &a)) return e;
  *s = {static_cast<unsigned>(a.mode), a.dev, a.ino, a.nlink, a.size,
        {static_cast<time_t>(a.atime_sec), static_cast<long>(a.atime_nsec)},
        {static_cast<time_t>(a.mtime_sec), static_cast<long>(a.mtime_nsec)}};
  return 0;
}
static inline int fstat(int h, struct stat *s) { return nm_result(nm_fstat(h, s)); }
static inline int nm_stat(const char *p, struct stat *s, bool follow) {
  uint64_t h;
  int e = __nomad_fs_lookup(p, follow, &h);
  if (!e) { e = nm_fstat(h, s); __nomad_fs_close(h); }
  return nm_result(e);
}
static inline int stat(const char *p, struct stat *s) { return nm_stat(p,s,true); }
static inline int lstat(const char *p, struct stat *s) { return nm_stat(p,s,false); }

static inline int open(const char *p, int flags, mode_t mode = 0666) {
  uint64_t h;
  int e = __nomad_fs_open(p, (flags & O_CREAT) != 0, mode, &h);
  if (e) return nm_result(e);
  if (h > INT_MAX) { __nomad_fs_close(h); return nm_result(EMFILE); }
  return static_cast<int>(h);
}
static inline int close(int h) { return nm_result(__nomad_fs_close(h)); }
// Used only by copy_file over a file that is there, right before it cuts that
// file: a volume that keeps no modes (HLFS) refuses here with EROFS, one that
// is read-only does so there too.
static inline int fchmod(int h, mode_t m) {
  int e = __nomad_fs_mode(h,m);
  return nm_result(e == EROFS ? 0 : e);
}
static inline int ftruncate(int h, off_t n) {
  return nm_result(n < 0 ? EINVAL : __nomad_fs_resize(h,n));
}
static inline int fchmodat(int dir, const char *p, mode_t m, int flags) {
  if (dir != AT_FDCWD) return nm_result(ENOTSUP);
  uint64_t h;
  int e = __nomad_fs_lookup(p, !(flags & AT_SYMLINK_NOFOLLOW), &h);
  if (!e) { e = __nomad_fs_mode(h,m); __nomad_fs_close(h); }
  return nm_result(e);
}
static inline int chmod(const char *p, mode_t m) { return fchmodat(AT_FDCWD,p,m,0); }
static inline int mkdir(const char *p, mode_t m) {
  return nm_result(__nomad_fs_create(p,NM_FS_KIND_DIR,nullptr,m));
}
static inline int link(const char *a, const char *b) { return nm_result(__nomad_fs_link(a,b)); }
static inline int symlink(const char *a, const char *b) {
  return nm_result(__nomad_fs_create(b,NM_FS_KIND_SYMLINK,a,0777));
}
static inline ssize_t readlink(const char *p, char *b, size_t n) {
  size_t got;
  int e = __nomad_fs_readlink(p,b,n,&got);
  return e ? nm_result(e) : static_cast<ssize_t>(got);
}
static inline int truncate(const char *p, off_t n) {
  if (n < 0) return nm_result(EINVAL);
  uint64_t h;
  int e = __nomad_fs_open(p,0,UINT64_MAX,&h);
  if (!e) { e = __nomad_fs_resize(h,n); __nomad_fs_close(h); }
  return nm_result(e);
}
static inline int statvfs(const char *p, struct statvfs *s) {
  uint64_t h;
  int e = __nomad_fs_lookup(p,1,&h);
  nm_native_space v;
  if (!e) { e = __nomad_fs_space(h,&v); __nomad_fs_close(h); }
  if (!e) *s = {v.block_size,v.total,v.free,v.free};
  return nm_result(e);
}
static inline int utimensat(int dir, const char *p, const timespec ts[2], int flags) {
  if (dir != AT_FDCWD || flags) return nm_result(ENOTSUP);
  uint64_t h;
  int e = __nomad_fs_lookup(p,1,&h);
  if (!e) {
    if ((ts[0].tv_sec < 0 && ts[0].tv_nsec != UTIME_OMIT) ||
        (ts[1].tv_sec < 0 && ts[1].tv_nsec != UTIME_OMIT)) e = ERANGE;
    else {
      uint64_t row[] = {static_cast<uint64_t>(ts[0].tv_sec),static_cast<uint64_t>(ts[0].tv_nsec),
                        static_cast<uint64_t>(ts[1].tv_sec),static_cast<uint64_t>(ts[1].tv_nsec)};
      e = __nomad_fs_times(h,row);
    }
    __nomad_fs_close(h);
  }
  return nm_result(e);
}
static inline int utimes(const char *p, const timeval tv[2]) {
  timespec ts[2] = {{tv[0].tv_sec,tv[0].tv_usec*1000},{tv[1].tv_sec,tv[1].tv_usec*1000}};
  return utimensat(AT_FDCWD,p,ts,0);
}
static inline long pathconf(const char *, int key) {
  return key == _PC_PATH_MAX ? PATH_MAX : nm_result(EINVAL);
}
static inline char *getcwd(char *out, size_t n) {
  if (nm_result(__nomad_fs_getcwd(out,n))) return nullptr;
  return out;
}
static inline int chdir(const char *p) { return nm_result(__nomad_fs_chdir(p)); }
static inline char *realpath(const char *p, char *out) {
  bool allocated = !out;
  if (allocated) out = static_cast<char*>(malloc(PATH_MAX));
  if (!out) { errno = ENOMEM; return nullptr; }
  int e = __nomad_fs_canonical(p,out,PATH_MAX);
  if (e) { if (allocated) free(out); errno = e; return nullptr; }
  return out;
}

// Used only by libc++'s recursive removal. The parent is a native
// directory handle; WALK never follows the child symlink.
static inline int openat(int parent, const char *p, int flags) {
  (void)flags;
  uint64_t h;
  int e;
  if (parent == AT_FDCWD) {
    size_t n = strlen(p);
    if (n >= PATH_MAX) return nm_result(ENAMETOOLONG);
    while (n && p[n-1] == '/') --n;
    if (!n && *p) return nm_result(EBUSY);
    char path[PATH_MAX];
    memcpy(path,p,n);
    path[n] = 0;
    const char *last = path + n;
    while (last > path && last[-1] != '/') --last;
    if (!strcmp(last,".") || !strcmp(last,"..")) return nm_result(EINVAL);
    e = __nomad_fs_lookup(path,0,&h);
  } else {
    e = __nomad_fs_child(parent,p,&h);
  }
  if (e) return nm_result(e);
  nm_native_attr a;
  e = __nomad_fs_attr(h,&a);
  if (!e && !S_ISDIR(a.mode)) e = ENOTDIR;
  if (!e && h > INT_MAX) e = EMFILE;
  if (e) { __nomad_fs_close(h); return nm_result(e); }
  return static_cast<int>(h);
}
static inline int unlinkat(int parent, const char *p, int flags) {
  if (parent == AT_FDCWD)
    return nm_result(__nomad_fs_remove(p,flags == AT_REMOVEDIR));
  uint64_t h;
  int e = __nomad_fs_child(parent,p,&h);
  if (!e) e = __nomad_fs_unlink(h,flags == AT_REMOVEDIR);
  return nm_result(e);
}
