#pragma once
#include "adapter.h"
#define DT_UNKNOWN 0
#define DT_REG 1
#define DT_DIR 2
#define DT_LNK 3
#define DT_BLK 4
#define DT_CHR 5
#define DT_FIFO 6
#define DT_SOCK 7
struct dirent { unsigned char d_type; char d_name[NM_FS_NAME_MAX + 1]; };
struct DIR {
  uint64_t handle, cookie;
  size_t pos, len;
  bool removing;
  uint64_t previous_size;
  unsigned char page[4096];
  dirent entry;
};
static inline DIR *opendir(const char *p) {
  uint64_t h;
  int e = __nomad_fs_lookup(p,1,&h);
  if (e) { errno = e; return nullptr; }
  nm_native_attr a;
  e = __nomad_fs_attr(h,&a);
  if (!e && !S_ISDIR(a.mode)) e = ENOTDIR;
  DIR *d = e ? nullptr : static_cast<DIR*>(calloc(1,sizeof(DIR)));
  if (!d) { __nomad_fs_close(h); errno = e ? e : ENOMEM; return nullptr; }
  d->handle = h;
  return d;
}
static inline DIR *fdopendir(int h) {
  DIR *d = static_cast<DIR*>(calloc(1,sizeof(DIR)));
  if (!d) { errno = ENOMEM; return nullptr; }
  d->handle = h;
  d->removing = true;
  return d;
}
static inline int closedir(DIR *d) {
  int e = __nomad_fs_close(d->handle);
  free(d);
  return nm_result(e);
}
static inline dirent *readdir(DIR *d) {
  while (d->pos == d->len) {
    // Native READDIR cookies are indices, not stable positions after
    // unlink. Recursive removal consumes the page, then reads from zero.
    if (d->removing) {
      nm_native_attr a;
      int e = __nomad_fs_attr(d->handle,&a);
      if (e || (d->len && a.size >= d->previous_size)) {
        errno = e ? e : EBUSY;
        return nullptr;
      }
      d->previous_size = a.size;
      if (d->len) d->cookie = 0;
    }
    if (d->cookie == NM_FS_READDIR_END) return nullptr;
    d->len = sizeof(d->page);
    d->pos = 0;
    int e = __nomad_fs_readdir(d->handle,d->cookie,d->page,&d->len,&d->cookie);
    if (e) { d->cookie = NM_FS_READDIR_END; errno = e; return nullptr; }
  }
  const unsigned char *row = d->page + d->pos;
  size_t left = d->len - d->pos;
  if (left <= NM_FS_STAT_FIXED) { errno = EIO; return nullptr; }
  size_t n = 0;
  while (NM_FS_STAT_FIXED + n < left && n <= NM_FS_NAME_MAX && row[NM_FS_STAT_FIXED+n]) {
    if (row[NM_FS_STAT_FIXED+n] == '/') { errno = EIO; return nullptr; }
    ++n;
  }
  size_t record = NM_FS_STAT_FIXED + ((n+8) & ~size_t(7));
  if (!n || n > NM_FS_NAME_MAX || NM_FS_STAT_FIXED+n >= left || record > left) {
    errno = EIO; return nullptr;
  }
  d->pos += record;
  d->entry.d_type = row[0] == NM_FS_KIND_FILE ? DT_REG : row[0] == NM_FS_KIND_DIR ? DT_DIR :
                    row[0] == NM_FS_KIND_SYMLINK ? DT_LNK : DT_UNKNOWN;
  memcpy(d->entry.d_name,row + NM_FS_STAT_FIXED,n+1);
  return &d->entry;
}
