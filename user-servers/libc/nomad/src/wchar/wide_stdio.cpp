//===-- Wide-character I/O (ISO C 7.31.3) for nomad -------------*- C++ -*-===//
//
// One character at a time over the byte stream: the external encoding is
// UTF-8, which has no shift state to keep between calls. Streams have no
// orientation (fwide is absent): wide and byte calls may be mixed.
//
//===----------------------------------------------------------------------===//

#include "hdr/errno_macros.h"
#include "hdr/types/FILE.h"
#include "hdr/types/mbstate_t.h"
#include "hdr/types/wchar_t.h"
#include "hdr/types/wint_t.h"
#include "include/llvm-libc-macros/wchar-macros.h"
#include "src/__support/File/file.h"
#include "src/__support/common.h"
#include "src/__support/libc_errno.h"
#include "src/__support/macros/config.h"
#include "src/wchar/mbrtowc.h"
#include "src/wchar/wcrtomb.h"

extern "C" FILE *stdin;
extern "C" FILE *stdout;

namespace LIBC_NAMESPACE_DECL {

namespace {

constexpr size_t LONGEST = 4; // a character in UTF-8

File *file(::FILE *stream) { return reinterpret_cast<File *>(stream); }

wint_t get(::FILE *stream) {
  mbstate_t state{};
  for (size_t i = 0; i < LONGEST; ++i) {
    char byte;
    auto result = file(stream)->read(&byte, 1);
    if (result.has_error())
      libc_errno = result.error;
    if (result.value != 1) {
      if (i != 0 && !result.has_error())
        libc_errno = EILSEQ; // the file ends inside a character
      return WEOF;
    }
    wchar_t c;
    size_t n = LIBC_NAMESPACE::mbrtowc(&c, &byte, 1, &state);
    if (n == static_cast<size_t>(-1))
      return WEOF; // EILSEQ
    if (n != static_cast<size_t>(-2))
      return static_cast<wint_t>(c);
  }
  libc_errno = EILSEQ;
  return WEOF;
}

wint_t put(wchar_t c, ::FILE *stream) {
  char bytes[LONGEST];
  mbstate_t state{};
  size_t n = LIBC_NAMESPACE::wcrtomb(bytes, c, &state);
  if (n == static_cast<size_t>(-1))
    return WEOF; // EILSEQ
  auto result = file(stream)->write(bytes, n);
  if (result.has_error())
    libc_errno = result.error;
  return result.value == n ? static_cast<wint_t>(c) : WEOF;
}

} // namespace

wint_t fgetwc(::FILE *stream);
LLVM_LIBC_FUNCTION(wint_t, fgetwc, (::FILE * stream)) { return get(stream); }

wint_t getwc(::FILE *stream);
LLVM_LIBC_FUNCTION(wint_t, getwc, (::FILE * stream)) { return get(stream); }

wint_t getwchar();
LLVM_LIBC_FUNCTION(wint_t, getwchar, ()) { return get(::stdin); }

wint_t ungetwc(wint_t c, ::FILE *stream);
LLVM_LIBC_FUNCTION(wint_t, ungetwc, (wint_t c, ::FILE *stream)) {
  if (c == WEOF)
    return WEOF;
  char bytes[LONGEST];
  mbstate_t state{};
  size_t n = LIBC_NAMESPACE::wcrtomb(bytes, static_cast<wchar_t>(c), &state);
  if (n == static_cast<size_t>(-1))
    return WEOF;
  while (n > 0)
    if (file(stream)->ungetc(static_cast<unsigned char>(bytes[--n])) == EOF)
      return WEOF;
  return c;
}

wint_t fputwc(wchar_t c, ::FILE *stream);
LLVM_LIBC_FUNCTION(wint_t, fputwc, (wchar_t c, ::FILE *stream)) {
  return put(c, stream);
}

wint_t putwc(wchar_t c, ::FILE *stream);
LLVM_LIBC_FUNCTION(wint_t, putwc, (wchar_t c, ::FILE *stream)) {
  return put(c, stream);
}

wint_t putwchar(wchar_t c);
LLVM_LIBC_FUNCTION(wint_t, putwchar, (wchar_t c)) { return put(c, ::stdout); }

int fputws(const wchar_t *__restrict s, ::FILE *__restrict stream);
LLVM_LIBC_FUNCTION(int, fputws,
                   (const wchar_t *__restrict s, ::FILE *__restrict stream)) {
  for (; *s; ++s)
    if (put(*s, stream) == WEOF)
      return -1;
  return 0;
}

} // namespace LIBC_NAMESPACE_DECL
