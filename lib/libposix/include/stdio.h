#ifndef _NOMAD_POSIX_STDIO_H
#define _NOMAD_POSIX_STDIO_H
/* llvm-libc's ISO stdio, then POSIX's two bridges between streams and
 * descriptors, and popen, which answers ENOSYS (no shell). fileno knows
 * the standard streams and fdopen's, not an ISO C fopen's. */
#include_next <stdio.h>
#include <sys/types.h>
int fseeko(FILE *stream, off_t offset, int whence);
off_t ftello(FILE *stream);
FILE *popen(const char *command, const char *mode);
int pclose(FILE *stream);
int fileno(FILE *stream);
FILE *fdopen(int fd, const char *mode);
FILE *tmpfile(void);
#define P_tmpdir "/tmp"
#define L_tmpnam 20
#define TMP_MAX 10000
char *tmpnam(char *name);
ssize_t getdelim(char **__restrict line, size_t *__restrict size, int end, FILE *__restrict stream);
ssize_t getline(char **__restrict line, size_t *__restrict size, FILE *__restrict stream);
int dprintf(int fd, const char *__restrict format, ...) __attribute__((__format__(__printf__, 2, 3)));
int vdprintf(int fd, const char *__restrict format, __builtin_va_list args);
int asprintf(char **out, const char *format, ...) __attribute__((__format__(__printf__, 2, 3)));
int vasprintf(char **out, const char *format, __builtin_va_list args);
#endif
