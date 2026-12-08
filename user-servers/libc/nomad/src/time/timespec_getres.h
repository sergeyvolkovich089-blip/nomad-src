//===-- timespec_getres (C23) declaration ------------------------*- C++ -*-===//

#ifndef LLVM_LIBC_SRC_TIME_TIMESPEC_GETRES_H
#define LLVM_LIBC_SRC_TIME_TIMESPEC_GETRES_H

#include "hdr/types/struct_timespec.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

int timespec_getres(struct timespec *ts, int base);

} // namespace LIBC_NAMESPACE_DECL

#endif // LLVM_LIBC_SRC_TIME_TIMESPEC_GETRES_H
