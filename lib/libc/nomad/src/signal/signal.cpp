//===-- signal for nomad ----------------------------------------*- C++ -*-===//

#include "src/signal/signal.h"
#include "handlers.h"
#include "hdr/errno_macros.h"
#include "src/__support/common.h"
#include "src/__support/libc_errno.h"
#include "src/__support/macros/config.h"

#include <signal.h>

// A program with libposix: signal() is a sigaction there, so kill,
// raise and the mask see the handler.
extern "C" void (*__nomad_posix_signal(int, void (*)(int)))(int) __attribute__((weak));

namespace LIBC_NAMESPACE_DECL {

namespace nomad_os {
Handler signal_handlers[SIGNAL_MAX + 1] = {};
} // namespace nomad_os

using HandlerFn = void (*)(int);

LLVM_LIBC_FUNCTION(HandlerFn, signal, (int sig, HandlerFn handler)) {
  if (__nomad_posix_signal)
    return __nomad_posix_signal(sig, handler);
  if (sig < 1 || sig > nomad_os::SIGNAL_MAX || handler == SIG_ERR) {
    libc_errno = EINVAL;
    return SIG_ERR;
  }
  return __atomic_exchange_n(&nomad_os::signal_handlers[sig], handler,
                             __ATOMIC_ACQ_REL);
}

} // namespace LIBC_NAMESPACE_DECL
