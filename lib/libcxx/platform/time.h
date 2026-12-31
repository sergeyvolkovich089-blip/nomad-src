#pragma once
#include_next <time.h>
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
extern "C" int __nomad_cxx_clock_gettime(int, struct timespec*);
#define clock_gettime __nomad_cxx_clock_gettime
