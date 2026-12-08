/*
 * <signal.h> macros for nomad: the six ISO C signals, numbered as on
 * Linux (libposix uses the same numbers), and the three handler values.
 */
#ifndef LLVM_LIBC_MACROS_SIGNAL_MACROS_H
#define LLVM_LIBC_MACROS_SIGNAL_MACROS_H

#define SIGINT 2
#define SIGILL 4
#define SIGABRT 6
#define SIGFPE 8
#define SIGSEGV 11
#define SIGTERM 15

#define SIG_ERR ((void (*)(int))-1)
#define SIG_DFL ((void (*)(int))0)
#define SIG_IGN ((void (*)(int))1)

#endif /* LLVM_LIBC_MACROS_SIGNAL_MACROS_H */
