// Seen by libc++'s own sources first. Three functions they call are not in
// the C library; under private names they come from support.cpp, so that no
// program takes them for a whole swprintf or vasprintf.
#ifndef NOMAD_LIBCXX_SUPPORT_H
#define NOMAD_LIBCXX_SUPPORT_H

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <wchar.h>

extern "C" {
int __nomad_cxx_vasprintf(char** out, const char* format, va_list args);
// std::to_wstring's: one floating-point number, an ASCII format.
int __nomad_cxx_swprintf(wchar_t* out, size_t n, const wchar_t* format, ...);
}

#define vasprintf __nomad_cxx_vasprintf

namespace std {
inline namespace __1 {
using ::__nomad_cxx_swprintf;
}
} // namespace std
#define swprintf __nomad_cxx_swprintf

#endif
