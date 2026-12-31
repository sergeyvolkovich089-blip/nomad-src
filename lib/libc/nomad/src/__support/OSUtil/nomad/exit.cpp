//===-- nomad OSUtil exit: TASK_EXIT -----------------------------*- C++ -*-===//

#include "src/__support/OSUtil/exit.h"
#include "src/__support/macros/config.h"

#include <nomad.h>

// The runtime of a program with threads (lib/nomad-rt/src/c.rs).
extern "C" [[gnu::weak, noreturn]] void __nomad_exit_process(int status);

namespace LIBC_NAMESPACE_DECL {
namespace internal {

// The exit code's low byte is the status the supervisor sees.
[[noreturn]] void exit(int status) {
  // TASK_EXIT ends one thread, and the program with it only if it is the main one.
  if (__nomad_exit_process)
    __nomad_exit_process(status & 0xFF);
  nomad_task_exit(static_cast<uint64_t>(status) & 0xFF);
}

} // namespace internal
} // namespace LIBC_NAMESPACE_DECL
