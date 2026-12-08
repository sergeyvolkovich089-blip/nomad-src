//===-- rewind (ISO C 7.23.9.5) for nomad -----------------------*- C++ -*-===//
//
// (void)fseek(stream, 0L, SEEK_SET) with the error indicator cleared.
//
//===----------------------------------------------------------------------===//

#include "rewind.h"
#include "src/__support/File/file.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(void, rewind, (::FILE * stream)) {
  auto *f = reinterpret_cast<LIBC_NAMESPACE::File *>(stream);
  (void)f->seek(0, SEEK_SET);
  f->clearerr();
}

} // namespace LIBC_NAMESPACE_DECL
