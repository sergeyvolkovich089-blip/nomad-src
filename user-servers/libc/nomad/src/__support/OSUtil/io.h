//===-- OSUtil io for nomad (shadows the vendor's io.h) ---------*- C++ -*-===//
//
// The vendor header picks a platform by predefined macros, and nomad's
// target has none of its own; this overlay copy comes first on the
// include path.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIBC_SRC___SUPPORT_OSUTIL_IO_H
#define LLVM_LIBC_SRC___SUPPORT_OSUTIL_IO_H

#include "nomad/io.h"

#endif // LLVM_LIBC_SRC___SUPPORT_OSUTIL_IO_H
