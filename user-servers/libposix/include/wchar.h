#ifndef _NOMAD_POSIX_WCHAR_H
#define _NOMAD_POSIX_WCHAR_H
/* llvm-libc's ISO wchar, then POSIX's column widths. */
#include_next <wchar.h>
int wcwidth(wchar_t c);
int wcswidth(const wchar_t *s, size_t n);
#endif
