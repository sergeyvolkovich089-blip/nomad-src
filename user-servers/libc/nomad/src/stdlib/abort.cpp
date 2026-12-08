//===-- abort for nomad -----------------------------------------*- C++ -*-===//

#include "src/stdlib/abort.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"
#include "src/signal/nomad_raise.h"

#include <signal.h>

namespace LIBC_NAMESPACE_DECL {

// SIGABRT's handler runs (raise); abort never returns even when the
// handler does. Streams are not flushed.
LLVM_LIBC_FUNCTION(void, abort, ()) {
  raise(SIGABRT);
  nomad_os::terminate_by(SIGABRT);
}

} // namespace LIBC_NAMESPACE_DECL
