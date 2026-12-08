//===-- clock for nomad -----------------------------------------*- C++ -*-===//
//
// The kernel has no per-task CPU clock yet, so processor time is
// approximated by the time elapsed since the program started (ISO C
// asks for "the best approximation").
//
//===----------------------------------------------------------------------===//

#include "src/time/clock.h"
#include "clock_nomad.h"
#include "hdr/time_macros.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

namespace nomad_os {
uint64_t start_ticks = 0;
} // namespace nomad_os

LLVM_LIBC_FUNCTION(clock_t, clock, ()) {
  int64_t now = nomad_time_now();
  int64_t freq = nomad_time_freq();
  if (now < 0 || freq <= 0)
    return clock_t(-1);
  unsigned __int128 elapsed =
      static_cast<uint64_t>(now) - nomad_os::start_ticks;
  unsigned __int128 clocks = elapsed * CLOCKS_PER_SEC / static_cast<uint64_t>(freq);
  if (clocks > static_cast<unsigned __int128>(__INT64_MAX__))
    return clock_t(-1);
  return static_cast<clock_t>(clocks);
}

} // namespace LIBC_NAMESPACE_DECL
