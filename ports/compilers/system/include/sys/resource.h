#pragma once
#include "time.h"
struct rusage {
  struct timeval ru_utime, ru_stime;
};
#define RUSAGE_SELF 0
NM_SYS_BEGIN
int getrusage(int, struct rusage *) NM_SYS(getrusage);
NM_SYS_END
