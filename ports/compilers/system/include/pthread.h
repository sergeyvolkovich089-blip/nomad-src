#pragma once
/* What LLVM's threads need: the native threads under their POSIX names. */
#include "nomad-sys.h"
typedef struct nm_thread *pthread_t;
typedef uint64_t pthread_id_np_t;
typedef struct { size_t stack; } pthread_attr_t;
NM_SYS_BEGIN
int pthread_attr_init(pthread_attr_t *) NM_SYS(pthread_attr_init);
int pthread_attr_destroy(pthread_attr_t *) NM_SYS(pthread_attr_destroy);
/* 16 MiB at most: a larger wish gets that. */
int pthread_attr_setstacksize(pthread_attr_t *, size_t) NM_SYS(pthread_attr_setstacksize);
int pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *) NM_SYS(pthread_create);
int pthread_join(pthread_t, void **) NM_SYS(pthread_join);
int pthread_detach(pthread_t) NM_SYS(pthread_detach);
int pthread_getunique_np(pthread_t *, pthread_id_np_t *) NM_SYS(pthread_getunique_np);
pthread_id_np_t pthread_getthreadid_np(void) NM_SYS(pthread_getthreadid_np);
NM_SYS_END
