//===-- rewind (ISO C 7.23.9.5) for nomad -----------------------*- C++ -*-===//
#ifndef LLVM_LIBC_SRC_STDIO_REWIND_H
#define LLVM_LIBC_SRC_STDIO_REWIND_H

#include "hdr/types/FILE.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {
void rewind(::FILE *stream);
} // namespace LIBC_NAMESPACE_DECL

#endif
