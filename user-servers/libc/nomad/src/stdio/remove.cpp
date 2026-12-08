//===-- remove for nomad ----------------------------------------*- C++ -*-===//

#include "src/stdio/remove.h"
#include "src/__support/OSUtil/nomad/fs.h"
#include "src/__support/common.h"
#include "src/__support/libc_errno.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(int, remove, (const char *path)) {
  if (int err = nomad_os::fs_remove(path)) {
    libc_errno = err;
    return -1;
  }
  return 0;
}

} // namespace LIBC_NAMESPACE_DECL
