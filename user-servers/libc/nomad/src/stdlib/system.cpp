//===-- system for nomad: no command processor ------------------*- C++ -*-===//

#include "src/stdlib/system.h"
#include "hdr/errno_macros.h"
#include "src/__support/common.h"
#include "src/__support/libc_errno.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

// ISO C 7.24.4.8: a null command asks whether a command processor
// exists; there is none, so the answer is 0 and a command fails.
LLVM_LIBC_FUNCTION(int, system, (const char *command)) {
  if (command == nullptr)
    return 0;
  libc_errno = ENOSYS;
  return -1;
}

} // namespace LIBC_NAMESPACE_DECL
