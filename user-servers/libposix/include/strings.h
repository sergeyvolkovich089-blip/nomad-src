#ifndef _NOMAD_POSIX_STRINGS_H
#define _NOMAD_POSIX_STRINGS_H
#include <stddef.h>
int strcasecmp(const char *a, const char *b);
int strncasecmp(const char *a, const char *b, size_t n);
int ffs(int word);
char *index(const char *text, int c);
char *rindex(const char *text, int c);
void bzero(void *to, size_t n);
void bcopy(const void *from, void *to, size_t n);
int bcmp(const void *a, const void *b, size_t n);
#endif
