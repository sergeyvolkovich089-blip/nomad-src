#ifndef _NOMAD_POSIX_SYS_TIME_H
#define _NOMAD_POSIX_SYS_TIME_H
#include <sys/types.h>
#include <sys/select.h>
struct timezone {
    int tz_minuteswest;
    int tz_dsttime;
};
int gettimeofday(struct timeval *tv, void *tz);
/* Refused: the clock is the system's. */
int settimeofday(const struct timeval *tv, const struct timezone *tz);
int utimes(const char *path, const struct timeval times[2]);
int futimes(int fd, const struct timeval times[2]);
#define timerisset(t) ((t)->tv_sec || (t)->tv_usec)
#define timerclear(t) ((t)->tv_sec = (t)->tv_usec = 0)
#endif
