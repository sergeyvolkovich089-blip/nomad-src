// Early entry for the native shared C runtime. Nothing on this side of
// __nomad_link_startup_deferred may call into a DSO: the loader itself still needs
// a working heap, guard, and compiler-builtins memory routines.
#include <nomad.h>
#include <stdint.h>

extern "C" {
int main(int argc, char **argv, char **envp);
int __nomad_malloc_init(uint64_t pool, uint64_t aspace);
int __nomad_link_startup_deferred(uint64_t tranche);
uint64_t __nomad_tranche = 0;
[[gnu::visibility("hidden")]] void *__dso_handle = &__dso_handle;
uintptr_t __stack_chk_guard = 0;
[[noreturn]] void __stack_chk_fail() {
  nomad_log("stack smashing detected");
  nomad_task_exit(134);
}

using ArrayFn = void (*)();
using MainFn = int (*)(int, char **, char **);
extern ArrayFn __preinit_array_start[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __preinit_array_end[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __init_array_start[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __init_array_end[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __fini_array_start[] [[gnu::weak, gnu::visibility("hidden")]];
extern ArrayFn __fini_array_end[] [[gnu::weak, gnu::visibility("hidden")]];

[[noreturn]] void __nomad_libc_run(uint64_t tranche, uint64_t ticks,
                                  MainFn main_fn, ArrayFn preinit,
                                  ArrayFn init, ArrayFn fini);
}

namespace {
constexpr uint64_t TRANCHE_MAGIC = 0x00314E4152545A4DULL;
uint64_t find_role(uint64_t va, uint64_t role) {
  if (va == 0 || (va & 4095) != 0)
    return 0;
  const auto *words = reinterpret_cast<const uint64_t *>(va);
  if (words[0] != TRANCHE_MAGIC || words[1] > (4096 - 16) / 32)
    return 0;
  for (uint64_t i = 0; i < words[1]; ++i)
    if (words[2 + 4 * i] == role)
      return words[3 + 4 * i];
  return 0;
}

void run_preinit() {
  for (ArrayFn *f = __preinit_array_start; f != __preinit_array_end; ++f)
    (*f)();
}
void run_init() {
  for (ArrayFn *f = __init_array_start; f != __init_array_end; ++f)
    (*f)();
}
void run_fini() {
  for (ArrayFn *f = __fini_array_end; f != __fini_array_start;)
    (*--f)();
}
}

extern "C" [[noreturn, gnu::used, clang::no_stack_protector]]
void __nomad_start(uint64_t tranche) {
  uintptr_t guard = 0;
  nomad_random(&guard, sizeof(guard));
  __stack_chk_guard = guard & ~uintptr_t(0xFF);
  uint64_t ticks = static_cast<uint64_t>(nomad_time_now());
  __nomad_tranche = tranche;
  uint64_t pool = find_role(tranche, 2);
  uint64_t aspace = find_role(tranche, 1);
  if (!pool || !aspace || __nomad_malloc_init(pool, aspace) != 0)
    nomad_task_exit(127);
  if (int status = __nomad_link_startup_deferred(tranche))
    nomad_task_exit(static_cast<uint64_t>(status));
  // One DSO owns all C library state from this point onwards.
  __nomad_libc_run(tranche, ticks, main, run_preinit, run_init, run_fini);
}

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
