// The post-link half of crt1. Lives in libc.so, which owns the one
// birth record, errno TLS, stdio objects and at-exit registration table.
#include "src/__support/File/nomad/file.h"
#include "src/__support/OSUtil/nomad/sys.h"
#include "src/time/clock_nomad.h"
#include <stdint.h>

extern "C" {
void __nomad_run_startup_inits();
int __cxa_atexit(void (*)(void *), void *, void *);
[[noreturn]] void exit(int);
}

namespace {
using ArrayFn = void (*)();
void flush(void *) { __nomad_stdio_flush_all(); }
void fini(void *arg) { reinterpret_cast<ArrayFn>(arg)(); }
}

extern "C" [[noreturn, gnu::visibility("default")]]
void __nomad_libc_run(uint64_t tranche, uint64_t ticks,
                      int (*main_fn)(int, char **, char **),
                      ArrayFn preinit, ArrayFn init, ArrayFn finish) {
  namespace os = LIBC_NAMESPACE::nomad_os;
  os::start_ticks = ticks;
  os::adopt_tranche(tranche);
  __cxa_atexit(flush, nullptr, nullptr);
  __nomad_run_startup_inits();
  __cxa_atexit(fini, reinterpret_cast<void *>(finish), nullptr);
  preinit();
  init();
  exit(main_fn(os::boot.argc, os::boot.argv, os::boot.envp));
}
