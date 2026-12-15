#ifndef _NOMAD_POSIX_SYS_TYPES_H
#define _NOMAD_POSIX_SYS_TYPES_H
#include <stddef.h>
#include <llvm-libc-types/blkcnt_t.h>
#include <llvm-libc-types/blksize_t.h>
#include <llvm-libc-types/dev_t.h>
#include <llvm-libc-types/gid_t.h>
#include <llvm-libc-types/ino_t.h>
#include <llvm-libc-types/mode_t.h>
#include <llvm-libc-types/nlink_t.h>
#include <llvm-libc-types/off_t.h>
#include <llvm-libc-types/pid_t.h>
#include <llvm-libc-types/ssize_t.h>
#include <llvm-libc-types/suseconds_t.h>
#include <llvm-libc-types/time_t.h>
#include <llvm-libc-types/uid_t.h>
/* POSIX: holds a pid_t, uid_t or gid_t (musl: unsigned). */
typedef unsigned id_t;
#endif
