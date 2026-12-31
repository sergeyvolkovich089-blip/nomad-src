#ifndef _NOMAD_POSIX_SCHED_H
#define _NOMAD_POSIX_SCHED_H
#include <sys/types.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif
int sched_yield(void);
#ifdef __cplusplus
}
#endif
#endif
