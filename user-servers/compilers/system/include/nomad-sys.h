/* The descriptor calls LLVM is written against, over the native file and
 * process interface (../system.cpp). Seen only by the sources of the
 * compilers. The symbols carry a prefix of their own: nothing that links
 * with LLVM meets a second `open` or `read`. */
#pragma once
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define NM_SYS(name) __asm__("__nomad_sys_" #name)

typedef unsigned mode_t;
typedef long ssize_t;
typedef int pid_t;
typedef unsigned uid_t, gid_t;
typedef unsigned long dev_t, ino_t, nlink_t;
typedef long off_t;

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifdef __cplusplus
#define NM_SYS_BEGIN extern "C" {
#define NM_SYS_END }
#else
#define NM_SYS_BEGIN
#define NM_SYS_END
#endif
