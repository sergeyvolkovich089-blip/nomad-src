//===-- nomad stack protector: the guard and the failure path ---*- C++ -*-===//
//
// The freestanding target reads the canary from a global. crt1 fills it
// from the kernel CSPRNG before anything protected runs. A smashed stack
// ends the process at once: no signal handler runs on a corrupt stack.
//
//===----------------------------------------------------------------------===//

#include "sys.h"

#include <stdint.h>

extern "C" {

uintptr_t __stack_chk_guard = 0;

[[noreturn]] void __stack_chk_fail(void) {
  nomad_log("stack smashing detected");
  nomad_task_exit(134); // 128 + SIGABRT
}

} // extern "C"
