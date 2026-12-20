#ifndef _NOMAD_POSIX_STDLIB_H
#define _NOMAD_POSIX_STDLIB_H
/* llvm-libc's ISO stdlib, then POSIX's environment calls. */
#include_next <stdlib.h>

char ***__nomad_environ_slot(void);
#define environ (*__nomad_environ_slot())
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);
int putenv(char *word);
char *realpath(const char *path, char *resolved);
int posix_memalign(void **out, size_t alignment, size_t size);
const char *getprogname(void);
/* Pseudo-terminals (libposix's pty.rs). */
int posix_openpt(int flags);
int grantpt(int fd);
int unlockpt(int fd);
char *ptsname(int fd);
int ptsname_r(int fd, char *buf, size_t len);
#endif
