//===-- timespec_get for nomad ----------------------------------*- C++ -*-===//

#include "src/time/timespec_get.h"
#include "clock_nomad.h"
#include "hdr/time_macros.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(int, timespec_get, (struct timespec * ts, int base)) {
  if (base != TIME_UTC || !nomad_os::realtime(ts))
    return 0;
  return base;
}

} // namespace LIBC_NAMESPACE_DECL
