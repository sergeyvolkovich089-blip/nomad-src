#ifndef _NOMAD_POSIX_STDIO_H
#define _NOMAD_POSIX_STDIO_H
/* llvm-libc's ISO stdio, then POSIX's two bridges between streams and
 * descriptors. fileno answers the standard streams (0, 1, 2); a stream
 * over an arbitrary descriptor (fdopen) is not offered yet. */
#include_next <stdio.h>
int fileno(FILE *stream);
FILE *fdopen(int fd, const char *mode);
#endif
