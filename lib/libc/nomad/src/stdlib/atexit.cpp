// The LLVM implementation owns the sole callback list. Publish its
// reserved C ABI for callers in the executable and startup DSOs.
#include "src/stdlib/exit_handler.h"

namespace LIBC_NAMESPACE_DECL {
extern "C" [[gnu::visibility("default")]] int
__cxa_atexit(AtExitCallback *, void *, void *);
extern "C" [[gnu::visibility("default")]] void __cxa_finalize(void *);
}

#include "../../../../../contrib/llvm-libc/src/stdlib/atexit.cpp"
