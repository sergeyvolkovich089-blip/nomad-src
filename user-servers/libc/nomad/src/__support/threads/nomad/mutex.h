//===-- nomad: the libc-internal mutex ---------------------------*- C++ -*-===//
//
// llvm-libc's internal lock (stdio streams, the atexit table) for
// LIBC_THREAD_MODE_PLATFORM on nomad. One word: 0 free, 1 held. A waiter
// spins briefly, then gives its time slice back (TASK_YIELD). The
// critical sections it guards are short (a buffer copy, a table slot).
//
// Not recursive, not robust, not timed: ISO C's library needs none of
// these internally. threads.h (mtx_t) will get its own futex-backed
// lock when it arrives.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIBC_NOMAD_THREADS_MUTEX_H
#define LLVM_LIBC_NOMAD_THREADS_MUTEX_H

#include "src/__support/CPP/atomic.h"
#include "src/__support/macros/attributes.h"
#include "src/__support/macros/config.h"
#include "src/__support/threads/mutex_common.h"

#include <nomad.h> // the kernel ABI: TASK_YIELD

namespace LIBC_NAMESPACE_DECL {

namespace nomad_os {
LIBC_INLINE void yield() { (void)nomad_task_yield(); }
} // namespace nomad_os

class Mutex {
  cpp::Atomic<unsigned> word;

public:
  LIBC_INLINE constexpr Mutex(bool, bool, bool, bool) : word(0) {}

  LIBC_INLINE MutexError lock() {
    for (int spins = 0;; ++spins) {
      unsigned expected = 0;
      if (word.compare_exchange_strong(expected, 1u, cpp::MemoryOrder::ACQUIRE,
                                       cpp::MemoryOrder::RELAXED))
        return MutexError::NONE;
      if (spins >= 64)
        nomad_os::yield();
    }
  }

  LIBC_INLINE MutexError trylock() {
    unsigned expected = 0;
    return word.compare_exchange_strong(expected, 1u, cpp::MemoryOrder::ACQUIRE,
                                        cpp::MemoryOrder::RELAXED)
               ? MutexError::NONE
               : MutexError::BUSY;
  }

  LIBC_INLINE MutexError unlock() {
    if (word.exchange(0u, cpp::MemoryOrder::RELEASE) == 0)
      return MutexError::UNLOCK_WITHOUT_LOCK;
    return MutexError::NONE;
  }

  LIBC_INLINE MutexError reset() {
    word.store(0u, cpp::MemoryOrder::RELAXED);
    return MutexError::NONE;
  }
};

} // namespace LIBC_NAMESPACE_DECL

#endif // LLVM_LIBC_NOMAD_THREADS_MUTEX_H
