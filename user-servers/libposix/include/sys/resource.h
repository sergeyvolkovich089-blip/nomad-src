#ifndef _NOMAD_POSIX_SYS_RESOURCE_H
#define _NOMAD_POSIX_SYS_RESOURCE_H
/* struct rusage for wait3/wait4 (llvm-libc's type). libposix fills
 * nothing in it yet: the manager does not keep a reaped child's times. */
#include <sys/types.h>
#include <llvm-libc-types/struct_rusage.h>
#define RUSAGE_SELF 0
#define RUSAGE_CHILDREN (-1)
#endif
