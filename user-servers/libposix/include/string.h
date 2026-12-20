#ifndef _NOMAD_POSIX_STRING_H
#define _NOMAD_POSIX_STRING_H
#include_next <string.h>

#ifdef __cplusplus
extern "C" {
#endif
/* The POSIX form: 0 or an error number. */
int strerror_r(int error, char *buf, size_t len);
#ifdef __cplusplus
}
#endif
#endif
