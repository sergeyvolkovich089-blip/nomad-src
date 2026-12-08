//===-- rename for nomad ----------------------------------------*- C++ -*-===//

#include "src/stdio/rename.h"
#include "src/__support/OSUtil/nomad/fs.h"
#include "src/__support/common.h"
#include "src/__support/libc_errno.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(int, rename, (const char *from, const char *to)) {
  if (int err = nomad_os::fs_rename(from, to)) {
    libc_errno = err;
    return -1;
  }
  return 0;
}

} // namespace LIBC_NAMESPACE_DECL
