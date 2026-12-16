//===-- raise for nomad -----------------------------------------*- C++ -*-===//

#include "src/signal/raise.h"
#include "handlers.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

#include <signal.h>

// A program with libposix: its signals are libposix's (sigaction, the
// mask, job control), so raise is a kill to itself there.
extern "C" int __nomad_posix_raise(int) __attribute__((weak));

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(int, raise, (int sig)) {
  if (__nomad_posix_raise)
    return __nomad_posix_raise(sig);
  if (sig < 1 || sig > nomad_os::SIGNAL_MAX)
    return -1;
  // ISO C 7.14.1.1: the disposition resets to SIG_DFL before the
  // handler runs.
  nomad_os::Handler h = __atomic_exchange_n(&nomad_os::signal_handlers[sig],
                                            SIG_DFL, __ATOMIC_ACQ_REL);
  if (h == SIG_IGN) {
    __atomic_store_n(&nomad_os::signal_handlers[sig], SIG_IGN,
                     __ATOMIC_RELEASE);
    return 0;
  }
  if (h == SIG_DFL)
    nomad_os::terminate_by(sig);
  h(sig);
  return 0;
}

} // namespace LIBC_NAMESPACE_DECL
