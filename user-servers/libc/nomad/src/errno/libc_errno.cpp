// Nomad's errno slot. Keep the LLVM-libc internal Errno API, but export
// the C accessor with default visibility for the shared CRT.
#include "src/__support/libc_errno.h"
#include "src/__support/macros/attributes.h"

namespace LIBC_NAMESPACE_DECL {
namespace {
LIBC_THREAD_LOCAL int thread_errno;
}

extern "C" [[gnu::visibility("default")]] int *__llvm_libc_errno() noexcept {
  return &thread_errno;
}

void Errno::operator=(int value) { thread_errno = value; }
Errno::operator int() { return thread_errno; }
Errno libc_errno;
}
