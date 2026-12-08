#ifndef _NOMAD_POSIX_SYS_TIME_H
#define _NOMAD_POSIX_SYS_TIME_H
#include <sys/types.h>
#include <llvm-libc-types/struct_timeval.h>
struct timezone {
    int tz_minuteswest;
    int tz_dsttime;
};
int gettimeofday(struct timeval *tv, void *tz);
#endif
