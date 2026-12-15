//===-- nomad system layer: tranche, birth blob, log console ---*- C++ -*-===//

#include "sys.h"

#include "src/__support/macros/config.h"

#include <nomad/fsfile.h>

extern "C" void *malloc(size_t);

namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {

Boot boot = {0, 0, 0, 0, 0, nullptr, nullptr};

namespace {

// "MZTRAN1\0", little-endian; the header is magic + count, then
// 32-byte entries {kind, handle, badge, aux}.
constexpr uint64_t TRANCHE_MAGIC = 0x00314E4152545A4DULL;
constexpr uint64_t TRANCHE_MAX = (PAGE - 16) / 32;

// libposix's fork marker rides envp; it is not the program's.
constexpr char FORK_MARK[] = "LIBPOSIX_FORK_PID=";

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

bool starts_with(const char *s, const char *prefix) {
  for (; *prefix; ++s, ++prefix)
    if (*s != *prefix)
      return false;
  return true;
}

char *empty_vector[1] = {nullptr};

// Splits the blob (argv rows, empty row, envp rows, empty row, fd rows)
// into a heap copy; the fd section is libposix's and is skipped.
void adopt_blob(const char *blob, size_t len) {
  if (len == 0)
    return;
  char *copy = static_cast<char *>(malloc(len + 1));
  if (copy == nullptr)
    return;
  __builtin_memcpy(copy, blob, len);
  copy[len] = '\0';

  // First pass: count the rows of the first two sections.
  size_t rows[2] = {0, 0};
  int section = 0;
  for (size_t i = 0; i < len && section < 2;) {
    size_t n = __builtin_strlen(copy + i);
    if (n == 0)
      ++section;
    else
      ++rows[section];
    i += n + 1;
  }
  char **argv = static_cast<char **>(malloc((rows[0] + 1) * sizeof(char *)));
  char **envp = static_cast<char **>(malloc((rows[1] + 1) * sizeof(char *)));
  if (argv == nullptr || envp == nullptr)
    return;

  size_t na = 0, ne = 0;
  section = 0;
  for (size_t i = 0; i < len && section < 2;) {
    char *row = copy + i;
    size_t n = __builtin_strlen(row);
    if (n == 0)
      ++section;
    else if (section == 0)
      argv[na++] = row;
    else if (!starts_with(row, FORK_MARK))
      envp[ne++] = row;
    i += n + 1;
  }
  argv[na] = nullptr;
  envp[ne] = nullptr;
  boot.argc = static_cast<int>(na);
  boot.argv = argv;
  boot.envp = envp;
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
  boot.argv = empty_vector;
  boot.envp = empty_vector;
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
    case ROLE_ARGV:
      // No cap: badge = the blob's length, aux = its VA (one page).
      if (e[i].aux != 0 && e[i].badge <= PAGE)
        adopt_blob(reinterpret_cast<const char *>(e[i].aux), e[i].badge);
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
