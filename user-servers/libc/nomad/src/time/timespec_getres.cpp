//===-- timespec_getres (C23) for nomad -------------------------*- C++ -*-===//

#include "timespec_getres.h"
#include "clock_nomad.h"
#include "hdr/time_macros.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(int, timespec_getres, (struct timespec * ts, int base)) {
  if (base != TIME_UTC && base != TIME_MONOTONIC)
    return 0;
  long ns = nomad_os::resolution_ns();
  if (ns == 0)
    return 0;
  if (ts != nullptr) {
    ts->tv_sec = 0;
    ts->tv_nsec = ns;
  }
  return base;
}

} // namespace LIBC_NAMESPACE_DECL
