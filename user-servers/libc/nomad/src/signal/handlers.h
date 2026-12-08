//===-- nomad signals: the handler table -------------------------*- C++ -*-===//
//
// ISO C signals are synchronous here: raise() runs the handler in the
// calling thread. The kernel delivers no asynchronous signals to a C
// program yet, so nothing else ever calls a handler.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIBC_SRC_SIGNAL_NOMAD_HANDLERS_H
#define LLVM_LIBC_SRC_SIGNAL_NOMAD_HANDLERS_H

#include "src/__support/macros/config.h"

#include <nomad.h>

namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {

using Handler = void (*)(int);

// Signal numbers 1..63 are accepted (the six ISO ones mean something;
// the rest only carry handlers between signal() and raise()).
constexpr int SIGNAL_MAX = 63;

extern Handler signal_handlers[SIGNAL_MAX + 1];

// The default action of every ISO signal: abnormal termination, with
// the shell's 128 + signal status.
[[noreturn]] inline void terminate_by(int sig) {
  nomad_task_exit(static_cast<uint64_t>(128 + sig) & 0xFF);
}

} // namespace nomad_os
} // namespace LIBC_NAMESPACE_DECL

#endif // LLVM_LIBC_SRC_SIGNAL_NOMAD_HANDLERS_H
