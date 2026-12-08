//===-- nomad OSUtil exit: TASK_EXIT -----------------------------*- C++ -*-===//

#include "src/__support/OSUtil/exit.h"
#include "src/__support/macros/config.h"

#include <nomad.h>

namespace LIBC_NAMESPACE_DECL {
namespace internal {

// The exit code's low byte is the status the supervisor sees.
[[noreturn]] void exit(int status) {
  nomad_task_exit(static_cast<uint64_t>(status) & 0xFF);
}

} // namespace internal
} // namespace LIBC_NAMESPACE_DECL
