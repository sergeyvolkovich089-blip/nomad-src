#ifndef _NOMAD_POSIX_SYS_SELECT_H
#define _NOMAD_POSIX_SYS_SELECT_H
#include <llvm-libc-types/struct_timeval.h>

#define FD_SETSIZE 256
typedef struct {
    unsigned long __bits[FD_SETSIZE / 64];
} fd_set;
#define FD_ZERO(s) ((void)(*(s) = (fd_set){{0}}))
#define FD_SET(fd, s) ((void)((s)->__bits[(fd) / 64] |= 1ul << ((fd) % 64)))
#define FD_CLR(fd, s) ((void)((s)->__bits[(fd) / 64] &= ~(1ul << ((fd) % 64))))
#define FD_ISSET(fd, s) (((s)->__bits[(fd) / 64] >> ((fd) % 64)) & 1)
int select(int n, fd_set *r, fd_set *w, fd_set *e, struct timeval *timeout);
#endif
