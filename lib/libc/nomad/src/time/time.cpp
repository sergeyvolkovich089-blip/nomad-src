//===-- time for nomad ------------------------------------------*- C++ -*-===//

#include "src/time/time_func.h"
#include "clock_nomad.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(time_t, time, (time_t * tp)) {
  struct timespec ts;
  time_t t = nomad_os::realtime(&ts) ? ts.tv_sec : time_t(-1);
  if (tp != nullptr)
    *tp = t;
  return t;
}

} // namespace LIBC_NAMESPACE_DECL
