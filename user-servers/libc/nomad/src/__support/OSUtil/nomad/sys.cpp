//===-- nomad system layer: tranche, birth blob, log console ---*- C++ -*-===//

#include "sys.h"

#include "src/__support/macros/config.h"

#include <nomad/fsfile.h>

extern "C" void __nomad_rt_adopt(uint64_t tranche, uint64_t fs_base);
extern "C" void __nomad_rt_birth_vectors(int *, char ***, char ***);

namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {

Boot boot = {0, 0, 0, 0, 0, nullptr, nullptr};

namespace {

// "MZTRAN1\0", little-endian; the header is magic + count, then
// 32-byte entries {kind, handle, badge, aux}.
constexpr uint64_t TRANCHE_MAGIC = 0x00314E4152545A4DULL;
constexpr uint64_t TRANCHE_MAX = (PAGE - 16) / 32;

struct Entry {
  uint64_t kind, handle, badge, aux;
};

const Entry *entries(uint64_t va, uint64_t *count) {
  *count = 0;
  if (va == 0 || (va & (PAGE - 1)) != 0)
    return nullptr;
  const uint64_t *w = reinterpret_cast<const uint64_t *>(va);
  if (w[0] != TRANCHE_MAGIC || w[1] > TRANCHE_MAX)
    return nullptr;
  *count = w[1];
  return reinterpret_cast<const Entry *>(w + 2);
}

} // namespace

uint64_t tranche_find(uint64_t tranche_va, uint64_t role, uint64_t badge) {
  uint64_t count;
  const Entry *e = entries(tranche_va, &count);
  for (uint64_t i = 0; i < count; ++i)
    if (e[i].kind == role && (badge == 0 || e[i].badge == badge))
      return e[i].handle;
  return 0;
}

void adopt_tranche(uint64_t tranche_va) {
  uint64_t count;
  const Entry *e = entries(tranche_va, &count);
  for (uint64_t i = 0; i < count; ++i) {
    switch (e[i].kind) {
    case ROLE_POOL:
      if (boot.pool == 0)
        boot.pool = e[i].handle;
      break;
    case ROLE_SELF_AS:
      if (boot.self_as == 0)
        boot.self_as = e[i].handle;
      break;
    case ROLE_SERVICE:
      // Scoped FS sessions can carry their identity in the high word.
      if ((e[i].badge & UINT32_MAX) == NM_FS_SERVICE_BRAND && boot.fs_service == 0)
        boot.fs_service = e[i].handle;
      break;
    default:
      break;
    }
  }
  uint64_t rnd = 0;
  if (nomad_random(&rnd, sizeof(rnd)) == 0) {
    // 2^25 slots at 64 KiB granularity in [0x7C00_0000_0000, 0x7D80_0000_0000).
    boot.sys_va = SYS_VA_ASLR_LO + (rnd & ((1ULL << 25) - 1)) * 0x10000ULL;
  } else {
    boot.sys_va = SYS_VA_DEFAULT;
  }
  __nomad_rt_adopt(tranche_va, boot.sys_va);
  __nomad_rt_birth_vectors(&boot.argc, &boot.argv, &boot.envp);
}

void log_write(const char *data, size_t size) {
  constexpr size_t CHUNK = 31;
  char line[CHUNK + 1];
  size_t i = 0;
  while (i < size) {
    size_t n = 0;
    while (i + n < size && data[i + n] != '\n' && n < CHUNK)
      ++n;
    __builtin_memcpy(line, data + i, n);
    line[n] = '\0';
    // A bare newline ends the previous line; it is not a line itself.
    if (n > 0)
      nomad_log(line);
    i += n;
    if (i < size && data[i] == '\n')
      ++i;
  }
}

} // namespace nomad_os
} // namespace LIBC_NAMESPACE_DECL

extern "C" const char *__nomad_getprogname() {
  const auto &boot = LIBC_NAMESPACE::nomad_os::boot;
  if (boot.argc == 0 || boot.argv[0] == nullptr)
    return "";
  const char *name = boot.argv[0];
  for (const char *p = name; *p; ++p)
    if (*p == '/')
      name = p + 1;
  return name;
}
