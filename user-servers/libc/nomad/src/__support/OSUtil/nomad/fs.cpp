//===-- nomad system layer: the FS client ----------------------*- C++ -*-===//
//
// ISO C FILE and libc++ operations over nomad-rt's single native FS
// transport and path resolver. The C++ lock protects the language
// adapter's temporary buffers; the runtime owns the ring and frame.
//////////////////////////////////////////////////////////////////////
//===----------------------------------------------------------------------===//

#include "fs.h"
#include "sys.h"

#include "hdr/errno_macros.h"
#include "src/__support/CPP/mutex.h"
#include "src/__support/macros/config.h"
#include "src/__support/threads/mutex.h"

#include <nomad/fsfile.h>
#include <nomad/native-fs.h>
#include <nomad/proto/fs.h>
#include <nomad/ring.h>

extern "C" {
uint64_t __nomad_native_fs_call(uint64_t, uint64_t, uint64_t, unsigned char *, uint64_t *, uint64_t *);
uint64_t __nomad_native_fs_read(uint64_t, uint64_t, unsigned char *, size_t, size_t *);
uint64_t __nomad_native_path_absolute(const char *, char *);
uint64_t __nomad_native_fs_resolve(char *, bool, uint64_t *, uint8_t *, uint64_t *, bool *);
uint64_t __nomad_native_getcwd(char *, size_t);
uint64_t __nomad_native_chdir(const char *);
}

namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {

namespace {

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

Mutex fs_lock(false, false, false, false);
struct Reply { uint64_t result0, result1; };
unsigned char adapter_page[PAGE];
unsigned char *scratch() { return adapter_page; }

int status_errno(uint64_t status) {
  switch (status) {
  case NM_FS_OK: return 0;
  case UINT64_MAX: return ELOOP;
  case NM_FS_E_NOT_FOUND:
    return ENOENT;
  case NM_FS_E_BAD_HANDLE:
    return EBADF;
  case NM_FS_E_BOUNDS:
  case NM_FS_E_BAD_PATH:
  case NM_FS_E_BAD_OPCODE:
    return EINVAL;
  case NM_FS_E_READ_ONLY:
    return EROFS;
  case NM_FS_E_NAME_TOO_LONG:
    return ENAMETOOLONG;
  case NM_FS_E_EXISTS:
    return EEXIST;
  case NM_FS_E_NOT_DIR:
    return ENOTDIR;
  case NM_FS_E_NOT_FILE:
    return EISDIR;
  case NM_FS_E_DIR_NOT_EMPTY:
    return ENOTEMPTY;
  case NM_FS_E_PERM:
    return EACCES;
  case NM_FS_E_UNSUPPORTED:
    return ENOTSUP;
  case NM_FS_E_XDEV:
    return EXDEV;
  case NM_FS_E_NOSPC:
    return ENOSPC;
  case NM_FS_E_BUSY:
    return EBUSY;
  case NM_FS_E_HANDLES:
    return EMFILE;
  case NM_FS_E_NFILE:
    return ENFILE;
  default:
    return EIO;
  }
}

// The caller holds fs_lock. A private page stages input and output;
 // the runtime serializes and owns the actual mapped scratch frame.
int dialogue(uint64_t op, uint64_t handle, uint64_t offset, bool frame,
             Reply *out) {
  return status_errno(__nomad_native_fs_call(op, handle, offset,
      frame ? scratch() : nullptr, &out->result0, &out->result1));
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

// Static so the callers' stacks stay small; all under fs_lock.
char path_a[PAGE];
char path_b[PAGE];
char name_buf[NM_FS_NAME_MAX + 1];

int absolute_path(const char *path, char *out) {
  return status_errno(__nomad_native_path_absolute(path, out));
}

// Cuts an absolute path to its parent in place; returns where the last
// component started (0 for the root, which has none).
size_t cut_to_parent(char *abs) {
  size_t len = __builtin_strlen(abs);
  if (len <= 1)
    return 0;
  size_t slash = len;
  while (abs[slash - 1] != '/')
    --slash;
  abs[slash > 1 ? slash - 1 : 1] = '\0';
  return slash;
}

// Splits an absolute path in place: `abs` becomes the parent, the last
// component goes to name_buf. The root has no name: EBUSY.
int split_parent(char *abs) {
  size_t len = __builtin_strlen(abs);
  while (len > 1 && abs[len-1] == '/')
    abs[--len] = '\0';
  if (len <= 1)
    return EBUSY;
  size_t slash = len;
  while (abs[slash - 1] != '/')
    --slash;
  if (len - slash > NM_FS_NAME_MAX)
    return ENAMETOOLONG;
  __builtin_memcpy(name_buf, abs + slash, len - slash + 1);
  if (name_buf[0] == '.' && (!name_buf[1] || (name_buf[1] == '.' && !name_buf[2])))
    return EINVAL;
  cut_to_parent(abs);
  return 0;
}

// The path or name into the request frame (the session first: the
// frame is mapped when the session connects).
int put_string(const char *s) {
  size_t n = __builtin_strlen(s);
  if (n >= PAGE)
    return ENAMETOOLONG;
  __builtin_memcpy(scratch(), s, n + 1);
  return 0;
}

uint64_t le64(const unsigned char *p) {
  uint64_t v;
  __builtin_memcpy(&v, p, 8);
  return v;
}

int stat_handle(uint64_t handle, uint8_t *kind, uint64_t *size) {
  Reply r;
  int err = dialogue(NM_FS_OP_STAT, handle, 0, true, &r);
  if (err)
    return err;
  *kind = scratch()[NM_FS_STAT_KIND_OFFSET];
  *size = le64(scratch() + NM_FS_STAT_SIZE_OFFSET);
  return 0;
}

void close_handle(uint64_t handle) {
  Reply r;
  (void)dialogue(NM_FS_OP_CLOSE, handle, 0, false, &r);
}

int resolve(char *abs, bool follow, uint64_t *handle, uint8_t *kind,
            uint64_t *size, bool *missing_final = nullptr) {
  return status_errno(__nomad_native_fs_resolve(abs, follow, handle, kind, size,
                                              missing_final));
}

int set_mode(uint64_t h, uint64_t mode);
int mode_of_new(uint64_t h, uint64_t mode);

int open_follow(char *abs, uint64_t *handle, uint8_t *kind, uint64_t *size) {
  return resolve(abs, true, handle, kind, size);
}

int read_unlocked(uint64_t handle, uint64_t offset, void *buf, size_t n,
                  size_t *got) {
  unsigned char *out = static_cast<unsigned char *>(buf);
  size_t done = 0;
  while (done < n) {
    size_t want = n - done < PAGE ? n - done : PAGE;
    size_t k = 0;
    int err = status_errno(__nomad_native_fs_read(handle, offset + done, out + done, want, &k));
    if (err) {
      *got = done;
      return err;
    }
    done += k;
    if (k == 0)
      break;
  }
  *got = done;
  return 0;
}

} // namespace

// ---------------------------------------------------------------------------
// The calls
// ---------------------------------------------------------------------------

int fs_open(const char *path, OpenHow how, uint64_t *handle, uint64_t *size) {
  cpp::lock_guard guard(fs_lock);
  if (how.create && *path && path[__builtin_strlen(path)-1] == '/')
    return EISDIR;
  // Two rounds: a create that loses a race to another creator opens
  // what that creator made.
  for (int round = 0;; ++round) {
    int err = absolute_path(path, path_a);
    if (err)
      return err;
    uint8_t kind;
    bool missing_final;
    err = resolve(path_a, !(how.create && how.exclusive), handle, &kind, size, &missing_final);
    if (err == ENOENT && missing_final && how.create) {
      // Create under the parent (itself followed if it is a link).
      if ((err = split_parent(path_a)) != 0)
        return err;
      uint64_t dir, dir_size;
      if ((err = open_follow(path_a, &dir, &kind, &dir_size)) != 0)
        return err;
      if (kind != NM_FS_KIND_DIR) {
        close_handle(dir);
        return ENOTDIR;
      }
      Reply r;
      err = put_string(name_buf);
      if (!err)
        err = dialogue(NM_FS_OP_CREATE, dir, NM_FS_KIND_FILE, true, &r);
      close_handle(dir);
      if (err == EEXIST && !how.exclusive && round == 0)
        continue;
      if (err)
        return err;
      *handle = r.result0;
      *size = 0;
      if ((err = mode_of_new(*handle, how.mode))) {
        close_handle(*handle);
        return err;
      }
      return 0;
    }
    if (err)
      return err;
    if (kind == NM_FS_KIND_DIR) {
      close_handle(*handle);
      return EISDIR;
    }
    if (how.create && how.exclusive) {
      close_handle(*handle);
      return EEXIST;
    }
    if (how.truncate && *size > 0) {
      Reply r;
      err = dialogue(NM_FS_OP_TRUNCATE, *handle, 0, false, &r);
      if (err) {
        close_handle(*handle);
        return err;
      }
      *size = 0;
    }
    return 0;
  }
}

int fs_read(uint64_t handle, uint64_t offset, void *buf, size_t n,
            size_t *got) {
  cpp::lock_guard guard(fs_lock);
  return read_unlocked(handle, offset, buf, n, got);
}

int fs_write(uint64_t handle, uint64_t offset, const void *buf, size_t n,
             size_t *put) {
  cpp::lock_guard guard(fs_lock);
  const unsigned char *in = static_cast<const unsigned char *>(buf);
  size_t done = 0;
  int err = 0;
  while (!err && done < n) {
    constexpr size_t max_payload = PAGE - NM_FS_WRITE_BUF_HEADER;
    size_t chunk = n - done < max_payload ? n - done : max_payload;
    uint64_t count = chunk;
    __builtin_memcpy(scratch(), &count, sizeof(count));
    __builtin_memcpy(scratch() + NM_FS_WRITE_BUF_HEADER, in + done, chunk);
    Reply r;
    err = dialogue(NM_FS_OP_WRITE_BUF, handle, offset + done, true, &r);
    if (err)
      break;
    if (r.result0 == 0) {
      err = EIO;
      break;
    }
    done += r.result0 < chunk ? static_cast<size_t>(r.result0) : chunk;
  }
  *put = done;
  return err;
}

int fs_size(uint64_t handle, uint64_t *size) {
  cpp::lock_guard guard(fs_lock);
  uint8_t kind;
  return stat_handle(handle, &kind, size);
}

int fs_close(uint64_t handle) {
  cpp::lock_guard guard(fs_lock);
  Reply r;
  return dialogue(NM_FS_OP_CLOSE, handle, 0, false, &r);
}

int fs_remove(const char *path, bool allow_directory, bool require_directory) {
  cpp::lock_guard guard(fs_lock);
  int err = absolute_path(path, path_a);
  if (err)
    return err;
  size_t len = __builtin_strlen(path_a);
  bool trailing = path_a[len-1] == '/';
  while (len > 1 && path_a[len-1] == '/')
    path_a[--len] = '\0';
  if (len <= 1)
    return allow_directory ? EBUSY : EISDIR;
  const char *last = path_a + len;
  while (last > path_a && last[-1] != '/')
    --last;
  if (last[0] == '.' && (!last[1] || (last[1] == '.' && !last[2])))
    return EINVAL;
  uint64_t handle, size;
  uint8_t kind;
  // A link is removed itself, never its target.
  if ((err = resolve(path_a, false, &handle, &kind, &size)) != 0)
    return err;
  if (path_a[1] == '\0') {
    close_handle(handle);
    return EBUSY;
  }
  if ((trailing || require_directory) && kind != NM_FS_KIND_DIR) {
    close_handle(handle);
    return ENOTDIR;
  }
  if (!allow_directory && kind == NM_FS_KIND_DIR) {
    close_handle(handle);
    return EISDIR;
  }
  Reply r;
  err = dialogue(NM_FS_OP_REMOVE, handle, 0, false, &r);
  if (err)
    close_handle(handle);
  return err;
}

int fs_rename(const char *from, const char *to) {
  cpp::lock_guard guard(fs_lock);
  int err = absolute_path(from, path_a);
  if (!err)
    err = absolute_path(to, path_b);
  if (err)
    return err;
  // Both names, back to back: "old NUL new NUL".
  char names[2 * (NM_FS_NAME_MAX + 1)];
  if ((err = split_parent(path_a)) != 0)
    return err;
  size_t old_len = __builtin_strlen(name_buf);
  __builtin_memcpy(names, name_buf, old_len + 1);
  if ((err = split_parent(path_b)) != 0)
    return err;
  size_t new_len = __builtin_strlen(name_buf);
  __builtin_memcpy(names + old_len + 1, name_buf, new_len + 1);

  uint64_t old_dir, new_dir, size;
  uint8_t kind;
  if ((err = open_follow(path_a, &old_dir, &kind, &size)) != 0)
    return err;
  if (kind != NM_FS_KIND_DIR) {
    close_handle(old_dir);
    return ENOTDIR;
  }
  if ((err = open_follow(path_b, &new_dir, &kind, &size)) != 0) {
    close_handle(old_dir);
    return err;
  }
  if (kind != NM_FS_KIND_DIR)
    err = ENOTDIR;
  if (!err) {
    __builtin_memcpy(scratch(), names, old_len + new_len + 2);
    Reply r;
    err = dialogue(NM_FS_OP_RENAME, old_dir, new_dir, true, &r);
  }
  close_handle(new_dir);
  close_handle(old_dir);
  return err;
}

} // namespace nomad_os
} // namespace LIBC_NAMESPACE_DECL

// Reserved runtime ABI; use these from libc++ without a POSIX fd table.
namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {
namespace {
int lookup(const char *p, bool follow, uint64_t *h, uint8_t *k, uint64_t *s) {
  int err = absolute_path(p, path_a);
  return err ? err : resolve(path_a, follow, h, k, s);
}
int record(uint64_t op, uint64_t h, void *data, size_t len, bool write, uint64_t *result1 = nullptr) {
  if (write)
    __builtin_memcpy(scratch(), data, len);
  Reply r;
  int err = dialogue(op, h, 0, true, &r);
  if (!err && !write) {
    if (r.result0 != len)
      return EIO;
    __builtin_memcpy(data, scratch(), len);
    if (result1)
      *result1 = r.result1;
  }
  return err;
}
int set_mode(uint64_t h, uint64_t mode) {
  uint64_t row[] = {mode & 07777, UINT64_MAX, UINT64_MAX};
  return record(NM_FS_OP_SETATTR, h, row, sizeof(row), true);
}
// The mode of what was made just now. A volume that took the file and says
// "read-only" to its mode keeps no modes (HLFS, FAT): the file is there, and
// its maker did not fail.
int mode_of_new(uint64_t h, uint64_t mode) {
  int err = mode == UINT64_MAX ? 0 : set_mode(h, mode);
  return err == EROFS ? 0 : err;
}
int parent(const char *p, uint64_t *h) {
  int err = absolute_path(p, path_b);
  if (!err)
    err = split_parent(path_b);
  if (err)
    return err;
  uint8_t kind;
  uint64_t size;
  err = open_follow(path_b, h, &kind, &size);
  if (!err && kind != NM_FS_KIND_DIR) {
    close_handle(*h);
    return ENOTDIR;
  }
  return err;
}
int copy_path(const char *p, char *out, size_t len) {
  size_t n = __builtin_strlen(p) + 1;
  if (n > len)
    return ERANGE;
  __builtin_memcpy(out, p, n);
  return 0;
}
} // namespace

extern "C" [[gnu::visibility("default")]] int __nomad_fs_lookup(const char *p, int follow, uint64_t *h) {
  cpp::lock_guard guard(fs_lock);
  uint8_t k;
  uint64_t size;
  return lookup(p, follow, h, &k, &size);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_child(uint64_t dir, const char *name, uint64_t *h) {
  cpp::lock_guard guard(fs_lock);
  size_t n = __builtin_strlen(name);
  if (!n || n > NM_FS_NAME_MAX)
    return EINVAL;
  for (size_t i = 0; i < n; ++i)
    if (name[i] == '/')
      return EINVAL;
  if ((n == 1 && name[0] == '.') || (n == 2 && name[0] == '.' && name[1] == '.'))
    return EINVAL;
  int err = put_string(name);
  Reply r;
  if (!err)
    err = dialogue(NM_FS_OP_WALK, dir, 0, true, &r);
  if (!err)
    *h = r.result0;
  return err;
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_unlink(uint64_t h, int directory) {
  cpp::lock_guard guard(fs_lock);
  uint8_t kind;
  uint64_t size;
  int err = stat_handle(h, &kind, &size);
  if (!err && (kind == NM_FS_KIND_DIR) != (directory != 0))
    err = directory ? ENOTDIR : EISDIR;
  if (!err) {
    Reply r;
    err = dialogue(NM_FS_OP_REMOVE, h, 0, false, &r);
  }
  if (err)
    close_handle(h);
  return err;
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_open(const char *p, int create, uint64_t mode, uint64_t *h) {
  uint64_t size;
  return fs_open(p, {create != 0, false, false, mode}, h, &size);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_open_how(const char *p, unsigned how, uint64_t mode, uint64_t *h) {
  uint64_t size;
  return fs_open(p, {(how & NM_NATIVE_CREATE) != 0, (how & NM_NATIVE_NEW) != 0, (how & NM_NATIVE_EMPTY) != 0, mode}, h, &size);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_read(uint64_t h, uint64_t offset, void *buf, size_t n, size_t *done) {
  return fs_read(h, offset, buf, n, done);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_write(uint64_t h, uint64_t offset, const void *buf, size_t n, size_t *done) {
  return fs_write(h, offset, buf, n, done);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_close(uint64_t h) { return fs_close(h); }
extern "C" [[gnu::visibility("default")]] int __nomad_fs_attr(uint64_t h, nm_native_attr *a) {
  cpp::lock_guard guard(fs_lock);
  static_assert(offsetof(nm_native_attr, dev) == 96);
  return record(NM_FS_OP_GETATTR, h, a, offsetof(nm_native_attr, dev), false, &a->dev);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_mode(uint64_t h, uint64_t mode) {
  cpp::lock_guard guard(fs_lock);
  return set_mode(h, mode);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_times(uint64_t h, const uint64_t times[4]) {
  cpp::lock_guard guard(fs_lock);
  uint64_t row[4];
  __builtin_memcpy(row, times, sizeof(row));
  return record(NM_FS_OP_SETTIME, h, row, sizeof(row), true);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_resize(uint64_t h, uint64_t size) {
  cpp::lock_guard guard(fs_lock);
  Reply r;
  return dialogue(NM_FS_OP_TRUNCATE, h, size, false, &r);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_space(uint64_t h, nm_native_space *s) {
  cpp::lock_guard guard(fs_lock);
  static_assert(sizeof(nm_native_space) == NM_FS_STATVFS_FIXED);
  return record(NM_FS_OP_STATVFS, h, s, sizeof(*s), false);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_create(const char *p, unsigned kind, const char *target, uint64_t mode) {
  cpp::lock_guard guard(fs_lock);
  if (target && !*target)
    return EINVAL;
  if (kind != NM_FS_KIND_DIR && *p && p[__builtin_strlen(p)-1] == '/')
    return ENOTDIR;
  uint64_t dir;
  int err = parent(p, &dir);
  if (err)
    return err;
  err = put_string(name_buf);
  if (!err && target) {
    size_t offset = __builtin_strlen(name_buf) + 1;
    size_t n = __builtin_strlen(target) + 1;
    if (offset + n > PAGE)
      err = ENAMETOOLONG;
    else
      __builtin_memcpy(scratch() + offset, target, n);
  }
  Reply r;
  if (!err)
    err = dialogue(NM_FS_OP_CREATE, dir, kind, true, &r);
  close_handle(dir);
  if (!err) {
    if (kind != NM_FS_KIND_SYMLINK)
      err = mode_of_new(r.result0, mode);
    close_handle(r.result0);
  }
  return err;
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_link(const char *a, const char *b) {
  cpp::lock_guard guard(fs_lock);
  uint64_t from, dir, size;
  uint8_t kind;
  int err = lookup(a, false, &from, &kind, &size);
  if (err)
    return err;
  err = parent(b, &dir);
  if (!err) {
    err = put_string(name_buf);
    Reply r;
    if (!err)
      err = dialogue(NM_FS_OP_LINK, from, dir, true, &r);
    close_handle(dir);
  }
  close_handle(from);
  return err;
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_remove(const char *p, int directory) { return fs_remove(p, directory != 0, directory != 0); }
extern "C" [[gnu::visibility("default")]] int __nomad_fs_rename(const char *a, const char *b) { return fs_rename(a, b); }
extern "C" [[gnu::visibility("default")]] int __nomad_fs_readlink(const char *p, char *buf, size_t n, size_t *got) {
  cpp::lock_guard guard(fs_lock);
  uint64_t h, size;
  uint8_t kind;
  int err = lookup(p, false, &h, &kind, &size);
  if (err)
    return err;
  *got = 0;
  err = kind == NM_FS_KIND_SYMLINK ? read_unlocked(h, 0, buf, n, got) : EINVAL;
  close_handle(h);
  return err;
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_canonical(const char *p, char *buf, size_t n) {
  cpp::lock_guard guard(fs_lock);
  uint64_t h, size;
  uint8_t kind;
  int err = lookup(p, true, &h, &kind, &size);
  if (err)
    return err;
  close_handle(h);
  return copy_path(path_a, buf, n);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_getcwd(char *buf, size_t n) {
  cpp::lock_guard guard(fs_lock);
  uint64_t status = __nomad_native_getcwd(buf, n);
  return status == NM_FS_E_BOUNDS ? ERANGE : status_errno(status);
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_chdir(const char *p) {
  cpp::lock_guard guard(fs_lock);
  return status_errno(__nomad_native_chdir(p));
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_readdir(uint64_t h, uint64_t cookie, void *buf,
                                   size_t *len, uint64_t *next) {
  cpp::lock_guard guard(fs_lock);
  Reply r;
  int err = dialogue(NM_FS_OP_READDIR, h, cookie, true, &r);
  if (err)
    return err;
  if (r.result0 > PAGE || r.result0 > *len || r.result1 == cookie)
    return EIO;
  *len = r.result0;
  *next = r.result1;
  __builtin_memcpy(buf, scratch(), *len);
  return 0;
}
extern "C" [[gnu::visibility("default")]] int __nomad_fs_copy(uint64_t from, uint64_t to, uint64_t size) {
  // COPY is bounded per service call. Do not hold fs_lock across the entire
  // file; each reply carries the exact progress, including short copies.
  if (from > UINT32_MAX || to > UINT32_MAX)
    return ERANGE;
  for (uint64_t offset = 0; offset < size;) {
    cpp::lock_guard guard(fs_lock);
    Reply r;
    int err = dialogue(NM_FS_OP_COPY, from | (to << 32), offset, false, &r);
    if (err)
      return err;
    if (!r.result0 || r.result0 > UINT64_MAX - offset)
      return EIO;
    offset += r.result0;
  }
  return 0;
}
} // namespace nomad_os
} // namespace LIBC_NAMESPACE_DECL
