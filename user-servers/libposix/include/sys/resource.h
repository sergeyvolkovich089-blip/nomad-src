#ifndef _NOMAD_POSIX_SYS_RESOURCE_H
#define _NOMAD_POSIX_SYS_RESOURCE_H
/* wait3 and wait4 fill nothing in: the manager does not keep a reaped
 * child's times. */
#include <sys/types.h>
#include <sys/select.h>
struct rusage {
    struct timeval ru_utime, ru_stime;
    /* Nobody counts the rest: zeros. */
    long ru_maxrss, ru_ixrss, ru_idrss, ru_isrss, ru_minflt, ru_majflt, ru_nswap, ru_inblock, ru_oublock, ru_msgsnd,
        ru_msgrcv, ru_nsignals, ru_nvcsw, ru_nivcsw;
};
typedef unsigned long rlim_t;
struct rlimit {
    rlim_t rlim_cur;
    rlim_t rlim_max;
};
#define RLIM_INFINITY (~0UL)
#define RLIMIT_CPU 0
#define RLIMIT_FSIZE 1
#define RLIMIT_DATA 2
#define RLIMIT_STACK 3
#define RLIMIT_CORE 4
#define RLIMIT_RSS 5
#define RLIMIT_NPROC 6
#define RLIMIT_NOFILE 7
#define RLIMIT_MEMLOCK 8
#define RLIMIT_AS 9
int getrlimit(int what, struct rlimit *limit);
int setrlimit(int what, const struct rlimit *limit);
int getrusage(int who, struct rusage *usage);
#define RUSAGE_SELF 0
#define RUSAGE_CHILDREN (-1)
#endif
