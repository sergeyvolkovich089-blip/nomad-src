#ifndef _NOMAD_POSIX_STDLIB_H
#define _NOMAD_POSIX_STDLIB_H
/* llvm-libc's ISO stdlib, then POSIX's environment calls. */
#include_next <stdlib.h>
char ***__nomad_environ_slot(void);
#define environ (*__nomad_environ_slot())
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);
int putenv(char *word);
int posix_memalign(void **out, size_t alignment, size_t size);
const char *getprogname(void);
#endif
