//===-- getenv for nomad: the birth blob's environment ----------*- C++ -*-===//

#include "src/stdlib/getenv.h"
#include "src/__support/OSUtil/nomad/sys.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

LLVM_LIBC_FUNCTION(char *, getenv, (const char *name)) {
  char **env = nomad_os::boot.envp;
  if (name == nullptr || name[0] == '\0' || env == nullptr)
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

} // namespace LIBC_NAMESPACE_DECL

// libposix's seam (environ, setenv): where getenv reads the environment.
extern "C" char ***__nomad_environ_slot(void) {
  return &LIBC_NAMESPACE::nomad_os::boot.envp;
}
