// What libc++, libc++abi and libunwind need from the system and neither
// the ISO C library nor libposix has.
#include "link.h"
#include "support.h"

#include <__locale_dir/support/nomad.h>
#include <cstdlib>
#include <cstring>
#include <climits>
#include <cwchar>

// The address that tells modules apart for __cxa_atexit: a program is one.
extern "C" __attribute__((visibility("hidden"))) void* __dso_handle = &__dso_handle;

// The start of the image; the loader maps the headers with the first
// segment.
extern "C" __attribute__((visibility("hidden"))) const Elf64_Ehdr __ehdr_start;

extern "C" bool __nomad_visit_startup_phdrs(int (*visit)(dl_phdr_info*, size_t, void*), void* data, int* result);

extern "C" int __nomad_iterate_phdr(int (*visit)(dl_phdr_info*, size_t, void*), void* data) {
  int result;
  if (__nomad_visit_startup_phdrs(visit, data, &result))
    return result;
  auto base = reinterpret_cast<uintptr_t>(&__ehdr_start);
  dl_phdr_info info{};
  info.dlpi_addr  = base; // a PIE is linked at 0
  info.dlpi_name  = "";
  info.dlpi_phdr  = reinterpret_cast<const Elf64_Phdr*>(base + __ehdr_start.e_phoff);
  info.dlpi_phnum = __ehdr_start.e_phnum;
  info.dlpi_adds  = 1;
  return visit(&info, sizeof info, data);
}

extern "C" int __nomad_cxx_vasprintf(char** out, const char* format, va_list args) {
  va_list again;
  va_copy(again, args);
  int n = vsnprintf(nullptr, 0, format, args);
  if (n >= 0) {
    *out = static_cast<char*>(malloc(static_cast<size_t>(n) + 1));
    n    = *out ? vsnprintf(*out, static_cast<size_t>(n) + 1, format, again) : -1;
  }
  va_end(again);
  return n;
}

extern "C" int __nomad_cxx_swprintf(wchar_t* out, size_t n, const wchar_t* format, ...) {
  char narrow[16];
  size_t i = 0;
  for (; format[i]; ++i) {
    if (i == sizeof narrow - 1 || format[i] > 0x7F)
      return -1;
    narrow[i] = static_cast<char>(format[i]);
  }
  narrow[i] = 0;
  char* text;
  va_list args;
  va_start(args, format);
  int len = __nomad_cxx_vasprintf(&text, narrow, args);
  va_end(args);
  if (len < 0)
    return -1;
  // Too small a buffer is an error for swprintf, not the length needed.
  int result = static_cast<size_t>(len) < n ? len : -1;
  if (result >= 0)
    for (int k = 0; k <= len; ++k)
      out[k] = static_cast<unsigned char>(text[k]);
  free(text);
  return result;
}

_LIBCPP_BEGIN_NAMESPACE_STD
namespace __locale {

size_t __mbsnrtowcs(wchar_t* dst, const char** src, size_t nmc, size_t len, mbstate_t* st, __locale_t) {
  const char* s = *src;
  size_t done   = 0;
  while (nmc > 0 && (!dst || done < len)) {
    wchar_t c;
    size_t n = std::mbrtowc(&c, s, nmc, st);
    if (n == static_cast<size_t>(-1)) {
      if (dst)
        *src = s;
      return n;
    }
    if (n == static_cast<size_t>(-2)) { // the rest is in *st
      s += nmc;
      break;
    }
    if (dst)
      dst[done] = c;
    if (n == 0) {
      if (dst)
        *src = nullptr;
      return done;
    }
    s += n;
    nmc -= n;
    ++done;
  }
  if (dst)
    *src = s;
  return done;
}

size_t __wcsnrtombs(char* dst, const wchar_t** src, size_t nwc, size_t len, mbstate_t* st, __locale_t) {
  const wchar_t* s = *src;
  size_t done      = 0;
  for (; nwc > 0; --nwc, ++s) {
    char bytes[MB_LEN_MAX];
    size_t n = std::wcrtomb(bytes, *s, st);
    if (n == static_cast<size_t>(-1)) {
      if (dst)
        *src = s;
      return n;
    }
    if (dst) {
      if (n > len - done)
        break;
      std::memcpy(dst + done, bytes, n);
    }
    if (!*s) {
      if (dst)
        *src = nullptr;
      return done + n - 1; // without the terminator
    }
    done += n;
  }
  if (dst)
    *src = s;
  return done;
}

} // namespace __locale
_LIBCPP_END_NAMESPACE_STD
