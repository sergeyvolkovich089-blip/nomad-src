//===-- nomad File: streams over the FS client and the log ------*- C++ -*-===//

#ifndef LLVM_LIBC_SRC___SUPPORT_FILE_NOMAD_FILE_H
#define LLVM_LIBC_SRC___SUPPORT_FILE_NOMAD_FILE_H

#include "hdr/types/off_t.h"
#include "src/__support/File/file.h"
#include "src/__support/macros/config.h"

#include <stdint.h>

namespace LIBC_NAMESPACE_DECL {

FileIOResult nomad_file_write(File *, const void *, size_t);
FileIOResult nomad_file_read(File *, void *, size_t);
ErrorOr<off_t> nomad_file_seek(File *, off_t, int);
int nomad_file_close(File *);

class NomadFile : public File {
public:
  enum class Kind : uint8_t {
    FS,      // a file of the FS service
    LOG,     // the kernel log console (stdout, stderr)
    FD,      // a descriptor of libposix (its fdopen)
    EMPTY,   // always at end of file (stdin until a console exists)
  };

  Kind kind;
  bool append;
  uint64_t handle; // FS: the server's handle
  uint64_t offset; // FS: the next read or write position
  NomadFile *prev = nullptr; // the open-files list (flushed at exit)
  NomadFile *next = nullptr;

  constexpr NomadFile(Kind k, uint64_t h, uint64_t off, bool app,
                      uint8_t *buffer, size_t buffer_size, int buffer_mode,
                      bool owned, File::ModeFlags modeflags)
      : File(&nomad_file_write, &nomad_file_read, &nomad_file_seek,
             &nomad_file_close, buffer, buffer_size, buffer_mode, owned,
             modeflags),
        kind(k), append(app), handle(h), offset(off) {}
};

} // namespace LIBC_NAMESPACE_DECL

// Flushes every open stream (crt1 registers it with atexit first, so it
// runs after the program's own handlers, as ISO C orders them).
// 0, or the errno of the first stream that did not take its bytes.
extern "C" int __nomad_stdio_flush_all(void);

#endif // LLVM_LIBC_SRC___SUPPORT_FILE_NOMAD_FILE_H
