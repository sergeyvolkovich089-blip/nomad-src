#ifndef _NOMAD_POSIX_STDLIB_H
#define _NOMAD_POSIX_STDLIB_H
/* llvm-libc's ISO stdlib, then POSIX's environment calls. */
#include_next <stdlib.h>
#include <alloca.h>

char ***__nomad_environ_slot(void);
#define environ (*__nomad_environ_slot())
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);
int putenv(char *word);
char *realpath(const char *path, char *resolved);
int posix_memalign(void **out, size_t alignment, size_t size);
const char *getprogname(void);
int clearenv(void);
int mblen(const char *text, size_t n);
/* libc has one of its own, which knows no shell: the name tells them apart. */
int system(const char *command) __asm__("__nomad_posix_system");
int mkstemp(char *name);
int mkostemp(char *name, int flags);
int mkstemps(char *name, int suffix);
int mkostemps(char *name, int suffix, int flags);
char *mkdtemp(char *name);
char *mktemp(char *name);
long random(void);
void srandom(unsigned seed);
int rand_r(unsigned *seed);
/* Pseudo-terminals (libposix's pty.rs). */
int posix_openpt(int flags);
int grantpt(int fd);
int unlockpt(int fd);
char *ptsname(int fd);
int ptsname_r(int fd, char *buf, size_t len);
#endif
