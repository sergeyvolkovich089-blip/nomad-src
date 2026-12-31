//===-- nomad clocks: the kernel's time words -------------------*- C++ -*-===//

#ifndef LLVM_LIBC_SRC_TIME_CLOCK_NOMAD_H
#define LLVM_LIBC_SRC_TIME_CLOCK_NOMAD_H

#include "hdr/types/struct_timespec.h"
#include "src/__support/macros/config.h"

#include <nomad.h>

namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {

// UTC from the kernel's published wall clock; false until a clock
// source has published it.
inline bool realtime(struct timespec *ts) {
  int64_t ns = nomad_time_realtime();
  if (ns < 0)
    return false;
  ts->tv_sec = static_cast<time_t>(ns / 1000000000);
  ts->tv_nsec = static_cast<long>(ns % 1000000000);
  return true;
}

// Monotonic TSC time converted without intermediate overflow.
inline bool monotonic(struct timespec *ts) {
  int64_t ticks = nomad_time_now(), freq = nomad_time_freq();
  if (ticks < 0 || freq <= 0)
    return false;
  ts->tv_sec = static_cast<time_t>(ticks / freq);
  ts->tv_nsec = static_cast<long>(static_cast<__uint128_t>(ticks % freq) * 1000000000 / freq);
  return true;
}

// The kernel time base's resolution in nanoseconds (at least 1).
inline long resolution_ns() {
  int64_t freq = nomad_time_freq();
  if (freq <= 0)
    return 0;
  long ns = static_cast<long>((1000000000 + freq - 1) / freq);
  return ns > 0 ? ns : 1;
}

// The tick count crt1 read at program start (clock()'s epoch).
extern uint64_t start_ticks;

} // namespace nomad_os
} // namespace LIBC_NAMESPACE_DECL

#endif // LLVM_LIBC_SRC_TIME_CLOCK_NOMAD_H
