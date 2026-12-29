#ifndef _NOMAD_POSIX_SYS_TIMES_H
#define _NOMAD_POSIX_SYS_TIMES_H
#include <sys/types.h>
#include <llvm-libc-types/clock_t.h>
struct tms {
    clock_t tms_utime;
    clock_t tms_stime;
    clock_t tms_cutime;
    clock_t tms_cstime;
};
#ifdef __cplusplus
extern "C" {
#endif
clock_t times(struct tms *used);
#ifdef __cplusplus
}
#endif
#endif
