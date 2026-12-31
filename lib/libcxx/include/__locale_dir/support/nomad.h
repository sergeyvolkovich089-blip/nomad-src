// -*- C++ -*-
// libc++'s locale base API for Nomad. The system has one locale, "C",
// which is how the C library always behaves: a locale object is a mark
// that the name was accepted, and every call ignores it. Nothing here
// comes from POSIX (newlocale, uselocale, *_l).
#ifndef _LIBCPP___LOCALE_DIR_SUPPORT_NOMAD_H
#define _LIBCPP___LOCALE_DIR_SUPPORT_NOMAD_H

#include <__config>
#include <__cstddef/size_t.h>
#include <__utility/forward.h>
#include <cerrno>
#include <clocale>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cwchar>

#if !defined(_LIBCPP_HAS_NO_PRAGMA_SYSTEM_HEADER)
#  pragma GCC system_header
#endif

#define _LIBCPP_COLLATE_MASK (1 << LC_COLLATE)
#define _LIBCPP_CTYPE_MASK (1 << LC_CTYPE)
#define _LIBCPP_MONETARY_MASK (1 << LC_MONETARY)
#define _LIBCPP_NUMERIC_MASK (1 << LC_NUMERIC)
#define _LIBCPP_TIME_MASK (1 << LC_TIME)
#define _LIBCPP_MESSAGES_MASK (1 << 5)
#define _LIBCPP_ALL_MASK                                                                                               \
  (_LIBCPP_COLLATE_MASK | _LIBCPP_CTYPE_MASK | _LIBCPP_MONETARY_MASK | _LIBCPP_NUMERIC_MASK | _LIBCPP_TIME_MASK |       \
   _LIBCPP_MESSAGES_MASK)
#define _LIBCPP_LC_ALL LC_ALL

_LIBCPP_BEGIN_NAMESPACE_STD
namespace __locale {

struct __c_locale;
using __locale_t _LIBCPP_NODEBUG = __c_locale*;

#if defined(_LIBCPP_BUILDING_LIBRARY)
using __lconv_t _LIBCPP_NODEBUG = std::lconv;

inline _LIBCPP_HIDE_FROM_ABI __locale_t __newlocale(int, const char* __name, __locale_t) {
  // "" is the environment's locale: there is only the one.
  if (__name && (!*__name || !std::strcmp(__name, "C") || !std::strcmp(__name, "POSIX")))
    return reinterpret_cast<__locale_t>(1);
  errno = ENOENT;
  return nullptr;
}
inline _LIBCPP_HIDE_FROM_ABI void __freelocale(__locale_t) {}
inline _LIBCPP_HIDE_FROM_ABI char* __setlocale(int __category, const char* __name) {
  return std::setlocale(__category, __name);
}
inline _LIBCPP_HIDE_FROM_ABI __lconv_t* __localeconv(__locale_t&) { return std::localeconv(); }

inline _LIBCPP_HIDE_FROM_ABI size_t __mb_len_max(__locale_t) { return MB_CUR_MAX; }

#  if _LIBCPP_HAS_WIDE_CHARACTERS
inline _LIBCPP_HIDE_FROM_ABI wint_t __btowc(int __c, __locale_t) { return std::btowc(__c); }
inline _LIBCPP_HIDE_FROM_ABI int __wctob(wint_t __c, __locale_t) { return std::wctob(__c); }
inline _LIBCPP_HIDE_FROM_ABI size_t __wcrtomb(char* __s, wchar_t __c, mbstate_t* __st, __locale_t) {
  return std::wcrtomb(__s, __c, __st);
}
inline _LIBCPP_HIDE_FROM_ABI size_t __mbrtowc(wchar_t* __c, const char* __s, size_t __n, mbstate_t* __st, __locale_t) {
  return std::mbrtowc(__c, __s, __n, __st);
}
inline _LIBCPP_HIDE_FROM_ABI int __mbtowc(wchar_t* __c, const char* __s, size_t __n, __locale_t) {
  return std::mbtowc(__c, __s, __n);
}
inline _LIBCPP_HIDE_FROM_ABI size_t __mbrlen(const char* __s, size_t __n, mbstate_t* __st, __locale_t) {
  return std::mbrlen(__s, __n, __st);
}
inline _LIBCPP_HIDE_FROM_ABI size_t
__mbsrtowcs(wchar_t* __dst, const char** __src, size_t __len, mbstate_t* __st, __locale_t) {
  return std::mbsrtowcs(__dst, __src, __len, __st);
}

// The bounded forms are not ISO C: lib/libcxx/support.cpp.
_LIBCPP_EXPORTED_FROM_ABI size_t
__wcsnrtombs(char* __dst, const wchar_t** __src, size_t __nwc, size_t __len, mbstate_t* __st, __locale_t);
_LIBCPP_EXPORTED_FROM_ABI size_t
__mbsnrtowcs(wchar_t* __dst, const char** __src, size_t __nmc, size_t __len, mbstate_t* __st, __locale_t);
#  endif // _LIBCPP_HAS_WIDE_CHARACTERS
#endif   // _LIBCPP_BUILDING_LIBRARY

_LIBCPP_DIAGNOSTIC_PUSH
_LIBCPP_CLANG_DIAGNOSTIC_IGNORED("-Wformat-nonliteral")
_LIBCPP_CLANG_DIAGNOSTIC_IGNORED("-Wformat-security")

template <class... _Args>
_LIBCPP_HIDE_FROM_ABI int
__snprintf(char* __s, size_t __n, __locale_t, const char* __format, _Args&&... __args) {
  return std::snprintf(__s, __n, __format, std::forward<_Args>(__args)...);
}

template <class... _Args>
_LIBCPP_HIDE_FROM_ABI int __asprintf(char** __s, __locale_t, const char* __format, _Args&&... __args) {
  int __n = std::snprintf(nullptr, 0, __format, __args...);
  if (__n < 0)
    return -1;
  *__s = static_cast<char*>(std::malloc(static_cast<size_t>(__n) + 1));
  if (!*__s)
    return -1;
  return std::snprintf(*__s, static_cast<size_t>(__n) + 1, __format, __args...);
}

_LIBCPP_DIAGNOSTIC_POP

} // namespace __locale
_LIBCPP_END_NAMESPACE_STD

#include <__locale_dir/support/no_locale/characters.h>
#include <__locale_dir/support/no_locale/strtonum.h>

#endif // _LIBCPP___LOCALE_DIR_SUPPORT_NOMAD_H
