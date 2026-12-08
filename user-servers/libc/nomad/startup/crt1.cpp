//===-- crt1 for nomad: the C program's entry -------------------*- C++ -*-===//
//
// The loader starts a process at _start with the boot tranche's VA in
// rdi and the process's own address-space handle in rsi. This file runs
// the C world's birth:
//
//   0. the stack-protector canary (kernel CSPRNG);
//   1. the heap (libmalloc) from the tranche's pool and self-AS caps;
//   2. the boot facts: argv and the environment from the birth blob,
//      the FS service (connected on first use);
//   3. the at-exit order ISO C asks for: the program's atexit handlers,
//      then the static destructors (.fini_array), then the streams
//      flushed — registered here in reverse;
//   4. the constructors (.preinit_array, .init_array);
//   5. exit(main(argc, argv, envp)).
//
// Link: crt1.o, the program's objects, libc.a, libmalloc.a.
//
//===----------------------------------------------------------------------===//

#include "src/__support/File/nomad/file.h"
#include "src/__support/OSUtil/nomad/sys.h"
#include "src/time/clock_nomad.h"

#include <stdint.h>

extern "C" {

int main(int argc, char **argv, char **envp);
int __nomad_malloc_init(uint64_t pool, uint64_t aspace);
int __nomad_link_startup(uint64_t tranche);
int __cxa_atexit(void (*callback)(void *), void *payload, void *dso);
[[noreturn]] void exit(int status);
extern uintptr_t __stack_chk_guard;

// The boot tranche's VA, kept for the system's own native programs
// (libnomad-c reads the process's capabilities from it). Reserved
// name: not part of ISO C.
uint64_t __nomad_tranche = 0;

using ArrayFn = void (*)();
extern ArrayFn __preinit_array_start[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __preinit_array_end[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __init_array_start[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __init_array_end[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __fini_array_start[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __fini_array_end[] [[gnu::weak, gnu::visibility("hidden")]];

} // extern "C"

namespace {

namespace os = LIBC_NAMESPACE::nomad_os;

void flush_streams(void *) { __nomad_stdio_flush_all(); }

void run_fini(void *) {
  for (ArrayFn *f = __fini_array_end; f != __fini_array_start;)
    (*--f)();
}

} // namespace

// Not stack-protected itself: it sets the canary.
extern "C" [[noreturn, gnu::used, clang::no_stack_protector]] void
__nomad_start(uint64_t tranche) {
  // The canary first, from the kernel CSPRNG; its low byte zero stops
  // string-copy overflows from reproducing it.
  uintptr_t guard = 0;
  nomad_random(&guard, sizeof(guard));
  __stack_chk_guard = guard & ~uintptr_t(0xFF);

  os::start_ticks = static_cast<uint64_t>(nomad_time_now());
  __nomad_tranche = tranche;

  // The heap first: everything after may allocate.
  uint64_t pool = os::tranche_find(tranche, os::ROLE_POOL, 0);
  uint64_t aspace = os::tranche_find(tranche, os::ROLE_SELF_AS, 0);
  if (pool != 0 && aspace != 0)
    __nomad_malloc_init(pool, aspace);
  if (int status = __nomad_link_startup(tranche))
    exit(status);
  os::adopt_tranche(tranche);

  __cxa_atexit(flush_streams, nullptr, nullptr);
  __cxa_atexit(run_fini, nullptr, nullptr);

  for (ArrayFn *f = __preinit_array_start; f != __preinit_array_end; ++f)
    (*f)();
  for (ArrayFn *f = __init_array_start; f != __init_array_end; ++f)
    (*f)();

  exit(main(os::boot.argc, os::boot.argv, os::boot.envp));
}

// The loader's rsp is 16-aligned; a call leaves it as a function
// expects (16-aligned before the call). rbp is zeroed for unwinders.
// TASK_CTX_REGS requires a 16-aligned entry address.
asm(R"(
  .text
  .p2align 4
  .globl _start
  .type _start, @function
_start:
  xor %ebp, %ebp
  and $-16, %rsp
  call __nomad_start
  ud2
  .size _start, . - _start
)");
