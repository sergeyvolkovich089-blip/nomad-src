//===-- fflush (ISO C 7.23.5.2) for nomad -----------------------*- C++ -*-===//
//
// Upstream's takes no null pointer, which means every stream.
//
//===----------------------------------------------------------------------===//

#include "src/stdio/fflush.h"
#include "src/__support/File/file.h"
#include "src/__support/File/nomad/file.h"
#include "src/__support/common.h"
#include "src/__support/libc_errno.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(int, fflush, (::FILE * stream)) {
  int result = stream ? reinterpret_cast<LIBC_NAMESPACE::File *>(stream)->flush()
                      : __nomad_stdio_flush_all();
  if (result == 0)
    return 0;
  libc_errno = result;
  return EOF;
}

} // namespace LIBC_NAMESPACE_DECL
