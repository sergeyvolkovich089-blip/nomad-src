//===-- nomad File: streams over the FS client and the log ------*- C++ -*-===//

#include "file.h"

#include "hdr/errno_macros.h"
#include "hdr/stdio_macros.h"
#include "hdr/types/FILE.h"
#include "src/__support/CPP/mutex.h"
#include "src/__support/CPP/new.h"
#include "src/__support/File/file.h"
#include "src/__support/OSUtil/nomad/fs.h"
#include "src/__support/OSUtil/nomad/sys.h"
#include "src/__support/alloc-checker.h"
#include "src/__support/macros/config.h"
#include "src/__support/threads/mutex.h"

namespace LIBC_NAMESPACE_DECL {

namespace {

// FS files buffer a page: the wire moves a page per call.
constexpr size_t FS_BUFFER_SIZE = nomad_os::PAGE;

Mutex list_lock(false, false, false, false);
NomadFile *open_files = nullptr;

void list_add(NomadFile *f) {
  cpp::lock_guard guard(list_lock);
  f->next = open_files;
  if (open_files)
    open_files->prev = f;
  open_files = f;
}

void list_remove(NomadFile *f) {
  cpp::lock_guard guard(list_lock);
  if (f->prev)
    f->prev->next = f->next;
  else
    open_files = f->next;
  if (f->next)
    f->next->prev = f->prev;
}

NomadFile *as_nomad(File *f) { return reinterpret_cast<NomadFile *>(f); }

} // namespace

// The standard streams' seam: a program linked with libposix routes
// stdin/stdout/stderr to its descriptors 0/1/2 (the terminal) through
// these; otherwise they use the native birth-context streams. The
// stream's handle is the descriptor. They return the byte count, or
// -1 with the error in *err.
extern "C" [[gnu::weak, gnu::visibility("default")]]
long __nomad_stdio_write(int fd, const void *data, size_t size, int *err);
extern "C" [[gnu::weak, gnu::visibility("default")]]
long __nomad_stdio_read(int fd, void *buf, size_t size, int *err);
// The same seam for streams over any descriptor (__nomad_stdio_fdopen).
extern "C" [[gnu::weak, gnu::visibility("default")]]
long __nomad_stdio_seek(int fd, long offset, int whence, int *err);
extern "C" [[gnu::weak, gnu::visibility("default")]]
int __nomad_stdio_close(int fd);
extern "C" [[gnu::visibility("default")]] long __nomad_native_stdio_write(int slot, const void *data, size_t size, int *err);
extern "C" [[gnu::visibility("default")]] long __nomad_native_stdio_read(int slot, void *data, size_t size, int *err);
extern "C" [[gnu::visibility("default")]] void __nomad_native_stdio_close(int slot);

FileIOResult nomad_file_write(File *f, const void *data, size_t size) {
  NomadFile *nf = as_nomad(f);
  switch (nf->kind) {
  case NomadFile::Kind::FD:
  case NomadFile::Kind::LOG:
    if (__nomad_stdio_write) {
      int err = 0;
      long n = __nomad_stdio_write(static_cast<int>(nf->handle), data, size, &err);
      return n < 0 ? FileIOResult{0, err} : FileIOResult{static_cast<size_t>(n), 0};
    }
    if (nf->kind != NomadFile::Kind::LOG)
      return {0, EBADF};
    {
      int err = 0;
      long n = __nomad_native_stdio_write(static_cast<int>(nf->handle), data, size, &err);
      return n < 0 ? FileIOResult{0, err} : FileIOResult{static_cast<size_t>(n), 0};
    }
  case NomadFile::Kind::EMPTY:
    return {0, EBADF};
  case NomadFile::Kind::FS:
    break;
  }
  if (nf->append) {
    uint64_t end;
    if (int err = nomad_os::fs_size(nf->handle, &end))
      return {0, err};
    nf->offset = end;
  }
  size_t put = 0;
  int err = nomad_os::fs_write(nf->handle, nf->offset, data, size, &put);
  nf->offset += put;
  return {put, err};
}

FileIOResult nomad_file_read(File *f, void *buf, size_t size) {
  NomadFile *nf = as_nomad(f);
  // ISO C 7.23.3: a prompt is seen before its answer is waited for.
  if (f == stdin)
    stdout->flush();
  if ((nf->kind == NomadFile::Kind::EMPTY || nf->kind == NomadFile::Kind::FD) && __nomad_stdio_read) {
    int err = 0;
    long n = __nomad_stdio_read(static_cast<int>(nf->handle), buf, size, &err);
    return n < 0 ? FileIOResult{0, err} : FileIOResult{static_cast<size_t>(n), 0};
  }
  if (nf->kind == NomadFile::Kind::EMPTY) {
    int err = 0;
    long n = __nomad_native_stdio_read(static_cast<int>(nf->handle), buf, size, &err);
    return n < 0 ? FileIOResult{0, err} : FileIOResult{static_cast<size_t>(n), 0};
  }
  if (nf->kind != NomadFile::Kind::FS)
    return 0;
  size_t got = 0;
  int err = nomad_os::fs_read(nf->handle, nf->offset, buf, size, &got);
  nf->offset += got;
  return {got, err};
}

ErrorOr<off_t> nomad_file_seek(File *f, off_t offset, int whence) {
  NomadFile *nf = as_nomad(f);
  if (nf->kind == NomadFile::Kind::FD && __nomad_stdio_seek) {
    int err = 0;
    long at = __nomad_stdio_seek(static_cast<int>(nf->handle), offset, whence, &err);
    if (at < 0)
      return Error(err);
    return at;
  }
  if (nf->kind != NomadFile::Kind::FS)
    return Error(ESPIPE);
  off_t base;
  switch (whence) {
  case SEEK_SET:
    base = 0;
    break;
  case SEEK_CUR:
    base = static_cast<off_t>(nf->offset);
    break;
  case SEEK_END: {
    uint64_t end;
    if (int err = nomad_os::fs_size(nf->handle, &end))
      return Error(err);
    base = static_cast<off_t>(end);
    break;
  }
  default:
    return Error(EINVAL);
  }
  off_t target;
  if (__builtin_add_overflow(base, offset, &target) || target < 0)
    return Error(EINVAL);
  nf->offset = static_cast<uint64_t>(target);
  return target;
}

int nomad_file_close(File *f) {
  NomadFile *nf = as_nomad(f);
  if (nf->kind != NomadFile::Kind::FS && nf->kind != NomadFile::Kind::FD) {
    if (!__nomad_stdio_close)
      __nomad_native_stdio_close(static_cast<int>(nf->handle));
    return 0; // the standard streams are static
  }
  list_remove(nf);
  int err;
  if (nf->kind == NomadFile::Kind::FS)
    err = nomad_os::fs_close(nf->handle);
  else
    err = __nomad_stdio_close ? __nomad_stdio_close(static_cast<int>(nf->handle)) : 0;
  delete nf;
  return err;
}

ErrorOr<File *> openfile(const char *path, const char *mode) {
  using ModeFlags = File::ModeFlags;
  ModeFlags flags = File::mode_flags(mode);
  if (flags == 0)
    return Error(EINVAL);
  bool write = flags & ModeFlags(File::OpenMode::WRITE);
  bool append = flags & ModeFlags(File::OpenMode::APPEND);
  nomad_os::OpenHow how;
  how.create = write || append;
  how.truncate = write;
  how.exclusive = flags & ModeFlags(File::CreateType::EXCLUSIVE);

  uint64_t handle, size;
  if (int err = nomad_os::fs_open(path, how, &handle, &size))
    return Error(err);

  AllocChecker ac;
  uint8_t *buffer = new (ac) uint8_t[FS_BUFFER_SIZE];
  if (!ac) {
    nomad_os::fs_close(handle);
    return Error(ENOMEM);
  }
  auto *file = new (ac)
      NomadFile(NomadFile::Kind::FS, handle, append ? size : 0, append,
                buffer, FS_BUFFER_SIZE, _IOFBF, true, flags);
  if (!ac) {
    delete[] buffer;
    nomad_os::fs_close(handle);
    return Error(ENOMEM);
  }
  list_add(file);
  return file;
}

int get_fileno(File *f) {
  NomadFile *nf = as_nomad(f);
  return nf->kind == NomadFile::Kind::FS ? -1 : static_cast<int>(nf->handle);
}

// The standard streams. stderr is line buffered (ISO C: "not fully
// buffered"), which keeps the log line-shaped.
namespace {
uint8_t stdin_buffer[64];
uint8_t stdout_buffer[1024];
uint8_t stderr_buffer[256];
} // namespace

static NomadFile StdIn(NomadFile::Kind::EMPTY, 0, 0, false, stdin_buffer,
                       sizeof(stdin_buffer), _IOLBF, false,
                       File::ModeFlags(File::OpenMode::READ));
static NomadFile StdOut(NomadFile::Kind::LOG, 1, 0, false, stdout_buffer,
                        sizeof(stdout_buffer), _IOLBF, false,
                        File::ModeFlags(File::OpenMode::APPEND));
static NomadFile StdErr(NomadFile::Kind::LOG, 2, 0, false, stderr_buffer,
                        sizeof(stderr_buffer), _IOLBF, false,
                        File::ModeFlags(File::OpenMode::APPEND));

File *stdin = &StdIn;
File *stdout = &StdOut;
File *stderr = &StdErr;

} // namespace LIBC_NAMESPACE_DECL

extern "C" {

FILE *stdin = reinterpret_cast<FILE *>(&LIBC_NAMESPACE::StdIn);
FILE *stdout = reinterpret_cast<FILE *>(&LIBC_NAMESPACE::StdOut);
FILE *stderr = reinterpret_cast<FILE *>(&LIBC_NAMESPACE::StdErr);

// libposix's fdopen and fileno: a stream over one of its descriptors.
// Null with the error in *err; fileno answers -1 for a stream that has
// no descriptor (an ISO C fopen).
FILE *__nomad_stdio_fdopen(int fd, const char *mode, int *err) {
  using namespace LIBC_NAMESPACE;
  File::ModeFlags flags = File::mode_flags(mode);
  if (flags == 0) {
    *err = EINVAL;
    return nullptr;
  }
  AllocChecker ac;
  uint8_t *buffer = new (ac) uint8_t[FS_BUFFER_SIZE];
  if (!ac) {
    *err = ENOMEM;
    return nullptr;
  }
  auto *file = new (ac) NomadFile(NomadFile::Kind::FD, static_cast<uint64_t>(fd), 0,
                                  false, buffer, FS_BUFFER_SIZE, _IOFBF, true, flags);
  if (!ac) {
    delete[] buffer;
    *err = ENOMEM;
    return nullptr;
  }
  list_add(file);
  return reinterpret_cast<FILE *>(file);
}

int __nomad_stdio_fileno(FILE *f) {
  return LIBC_NAMESPACE::get_fileno(reinterpret_cast<LIBC_NAMESPACE::File *>(f));
}

size_t __fpending(FILE *stream) {
  return reinterpret_cast<LIBC_NAMESPACE::File *>(stream)->pending_output();
}

int __freading(FILE *stream) {
  return reinterpret_cast<LIBC_NAMESPACE::File *>(stream)->reading();
}

void __fpurge(FILE *stream) {
  reinterpret_cast<LIBC_NAMESPACE::File *>(stream)->purge();
}

size_t __freadahead(FILE *stream) {
  return reinterpret_cast<LIBC_NAMESPACE::File *>(stream)->read_ahead();
}

const char *__freadptr(FILE *stream, size_t *size) {
  return reinterpret_cast<LIBC_NAMESPACE::File *>(stream)->read_pointer(size);
}

void __freadptrinc(FILE *stream, size_t count) {
  reinterpret_cast<LIBC_NAMESPACE::File *>(stream)->advance_read_pointer(count);
}

void __fseterr(FILE *stream) {
  reinterpret_cast<LIBC_NAMESPACE::File *>(stream)->set_error();
}

int __nomad_stdio_flush_all(void) {
  using namespace LIBC_NAMESPACE;
  int error = 0;
  auto flush = [&error](File &f) {
    int result = f.flush();
    error = error ? error : result;
  };
  {
    cpp::lock_guard guard(list_lock);
    for (NomadFile *f = open_files; f; f = f->next)
      flush(*f);
  }
  flush(StdOut);
  flush(StdErr);
  return error;
}

} // extern "C"
