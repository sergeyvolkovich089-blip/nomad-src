//===-- wcscoll, wcsxfrm (ISO C 7.31.4.4) for nomad -------------*- C++ -*-===//
//
// The "C" locale collates by code: comparison is wcscmp, and the
// transformed string is the string.
//
//===----------------------------------------------------------------------===//

#include "hdr/types/size_t.h"
#include "hdr/types/wchar_t.h"
#include "src/__support/common.h"
#include "src/__support/macros/config.h"

namespace LIBC_NAMESPACE_DECL {

int wcscoll(const wchar_t *a, const wchar_t *b);
LLVM_LIBC_FUNCTION(int, wcscoll, (const wchar_t *a, const wchar_t *b)) {
  for (; *a && *a == *b; ++a, ++b)
    ;
  return *a < *b ? -1 : *a > *b;
}

size_t wcsxfrm(wchar_t *__restrict to, const wchar_t *__restrict from,
               size_t n);
LLVM_LIBC_FUNCTION(size_t, wcsxfrm,
                   (wchar_t *__restrict to, const wchar_t *__restrict from,
                    size_t n)) {
  size_t len = 0;
  for (; from[len]; ++len)
    if (len < n)
      to[len] = from[len];
  if (len < n)
    to[len] = 0;
  return len;
}

} // namespace LIBC_NAMESPACE_DECL
