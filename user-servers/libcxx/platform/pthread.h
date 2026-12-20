#pragma once
// Private adapter for libunwind, whose cache can serialize readers too.
#include <stdint.h>
typedef uint32_t pthread_rwlock_t;
#define PTHREAD_RWLOCK_INITIALIZER 0
extern "C" int __nomad_cxx_unwind_lock(uint32_t*);
extern "C" int __nomad_cxx_unwind_unlock(uint32_t*);
#define pthread_rwlock_rdlock __nomad_cxx_unwind_lock
#define pthread_rwlock_wrlock __nomad_cxx_unwind_lock
#define pthread_rwlock_unlock __nomad_cxx_unwind_unlock
