#ifndef _NOMAD_POSIX_STRING_H
#define _NOMAD_POSIX_STRING_H
#include_next <string.h>
#include <strings.h>

#ifdef __cplusplus
extern "C" {
#endif
/* The POSIX form: 0 or an error number. */
int strerror_r(int error, char *buf, size_t len);
char *strsignal(int sig);
char *strtok_r(char *__restrict text, const char *__restrict between, char **__restrict rest);
char *stpcpy(char *__restrict to, const char *__restrict from);
char *stpncpy(char *__restrict to, const char *__restrict from, size_t n);
/* Not POSIX's, but asked for by many. */
int strverscmp(const char *a, const char *b);
size_t strnlen(const char *text, size_t most);
size_t strlcpy(char *__restrict to, const char *__restrict from, size_t size);
size_t strlcat(char *__restrict to, const char *__restrict from, size_t size);
char *strsep(char **text, const char *between);
char *strchrnul(const char *text, int c);
char *strcasestr(const char *text, const char *part);
void *memmem(const void *data, size_t n, const void *part, size_t m);
void *memrchr(const void *data, int c, size_t n);
void *mempcpy(void *__restrict to, const void *__restrict from, size_t n);
#ifdef __cplusplus
}
#endif
#endif
