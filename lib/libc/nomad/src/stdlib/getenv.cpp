//===-- getenv for nomad: the birth blob's environment ----------*- C++ -*-===//

#include "src/stdlib/getenv.h"
#include "src/__support/OSUtil/nomad/sys.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

// A program with libposix changes the environment from several threads
// under its lock (setenv): the walk takes it too. The words themselves
// are never freed, so the answer outlives the lock.
extern "C" void __nomad_env_lock(void) __attribute__((weak));
extern "C" void __nomad_env_unlock(void) __attribute__((weak));

namespace LIBC_NAMESPACE_DECL {

static char *find(const char *name) {
  char **env = nomad_os::boot.envp;
  if (env == nullptr)
    return nullptr;
  for (; *env != nullptr; ++env) {
    const char *n = name;
    const char *e = *env;
    while (*n != '\0' && *n == *e) {
      ++n;
      ++e;
    }
    if (*n == '\0' && *e == '=')
      return const_cast<char *>(e + 1);
  }
  return nullptr;
}

LLVM_LIBC_FUNCTION(char *, getenv, (const char *name)) {
  if (name == nullptr || name[0] == '\0')
    return nullptr;
  if (__nomad_env_lock)
    __nomad_env_lock();
  char *found = find(name);
  if (__nomad_env_unlock)
    __nomad_env_unlock();
  return found;
}

} // namespace LIBC_NAMESPACE_DECL

// libposix's seam (environ, setenv): where getenv reads the environment.
extern "C" char ***__nomad_environ_slot(void) {
  return &LIBC_NAMESPACE::nomad_os::boot.envp;
}
