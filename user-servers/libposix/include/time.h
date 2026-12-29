#ifndef _NOMAD_POSIX_TIME_H
#define _NOMAD_POSIX_TIME_H

#include_next <time.h>
#include <llvm-libc-types/clockid_t.h>

#define CLOCK_REALTIME      0
#define CLOCK_MONOTONIC     1
#define CLOCK_MONOTONIC_RAW 4
#define CLOCK_BOOTTIME      7

#ifdef __cplusplus
extern "C" {
#endif

char *strptime(const char *__restrict text, const char *__restrict format, struct tm *__restrict out);
int clock_gettime(clockid_t clock, struct timespec *ts);
/* Refused: the clock is the system's. */
int clock_settime(clockid_t clock, const struct timespec *ts);
int clock_getres(clockid_t clock, struct timespec *ts);
int nanosleep(const struct timespec *req, struct timespec *rem);

#ifdef __cplusplus
}
#endif

#endif
