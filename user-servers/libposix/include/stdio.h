#ifndef _NOMAD_POSIX_STDIO_H
#define _NOMAD_POSIX_STDIO_H
/* llvm-libc's ISO stdio, then POSIX's two bridges between streams and
 * descriptors, and popen, which answers ENOSYS (no shell). fileno knows
 * the standard streams and fdopen's, not an ISO C fopen's. */
#include_next <stdio.h>
FILE *popen(const char *command, const char *mode);
int pclose(FILE *stream);
int fileno(FILE *stream);
FILE *fdopen(int fd, const char *mode);
#endif
