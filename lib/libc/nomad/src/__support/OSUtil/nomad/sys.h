//===-- nomad system layer: the process's boot facts ------------*- C++ -*-===//
//
// The minimal OS layer libc carries itself: it speaks the kernel ABI
// (<nomad.h>) and the FS wire directly, so a C program needs nothing
// but crt1.o, libc.a and libmalloc. Every name here is internal.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIBC_SRC___SUPPORT_OSUTIL_NOMAD_SYS_H
#define LLVM_LIBC_SRC___SUPPORT_OSUTIL_NOMAD_SYS_H

#include "src/__support/macros/config.h"

#include <nomad.h>
#include <stddef.h>
#include <stdint.h>

namespace LIBC_NAMESPACE_DECL {
namespace nomad_os {

constexpr size_t PAGE = 4096;

// libc's own pages, randomized below libmalloc's arena (0x7E00_0000_0000).
constexpr uint64_t SYS_VA_DEFAULT = 0x7D0000000000;
constexpr uint64_t SYS_VA_ASLR_LO = 0x7C0000000000;

// Tranche roles (lib/libnomad/src/tranche.rs).
constexpr uint64_t ROLE_SELF_AS = 1;
constexpr uint64_t ROLE_POOL = 2;
constexpr uint64_t ROLE_SERVICE = 8;
constexpr uint64_t ROLE_ARGV = 13;

// What the loader gave the process, read once by crt1 before
// constructors run. A missing cap reads as 0.
struct Boot {
  uint64_t pool;
  uint64_t self_as;
  uint64_t fs_service;
  uint64_t sys_va;
  int argc;
  char **argv;
  char **envp;
};

extern Boot boot;

inline uint64_t sys_va() { return boot.sys_va ? boot.sys_va : SYS_VA_DEFAULT; }
inline uint64_t ring_va() { return sys_va(); }
inline uint64_t scratch_va() { return sys_va() + 0x10000; }
inline uint64_t window_va() { return sys_va() + 0x20000; }

// Reads the tranche page at `tranche_va` and the birth blob it names;
// builds argv/envp on the heap (the heap must be armed). Never fails:
// whatever is missing stays empty.
void adopt_tranche(uint64_t tranche_va);

// The tranche entry with `role` (and, when `badge` is nonzero, that
// badge); 0 when absent.
uint64_t tranche_find(uint64_t tranche_va, uint64_t role, uint64_t badge);

// The kernel log console: one log line per newline, chunked to the
// log's 31-byte line budget.
void log_write(const char *data, size_t size);

} // namespace nomad_os
} // namespace LIBC_NAMESPACE_DECL

#endif // LLVM_LIBC_SRC___SUPPORT_OSUTIL_NOMAD_SYS_H
