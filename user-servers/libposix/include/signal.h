#ifndef _NOMAD_POSIX_SIGNAL_H
#define _NOMAD_POSIX_SIGNAL_H
/* llvm-libc's ISO half (signal, raise, the six ISO numbers), then
 * the POSIX half; numbers as on Linux, which libposix uses too. */
#include_next <signal.h>
#include <sys/types.h>
#include <setjmp.h>

#define SIGHUP 1
#define SIGQUIT 3
#define SIGTRAP 5
#define SIGBUS 7
#define SIGKILL 9
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGPIPE 13
#define SIGALRM 14
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGTSTP 20
#define SIGTTIN 21
#define SIGTTOU 22
#define SIGURG 23
#define SIGXCPU 24
#define SIGXFSZ 25
#define SIGVTALRM 26
#define SIGPROF 27
#define SIGWINCH 28
#define SIGIO 29
#define SIGPOLL SIGIO
#define SIGPWR 30
#define SIGSYS 31
#define NSIG 32

typedef unsigned long sigset_t;
typedef void (*sighandler_t)(int);

/* siginfo_t (B.3 SA_SIGINFO): musl's x86-64 layout — 128 bytes, the
 * payload union at offset 16 (si_pid/si_uid for kill, si_addr for a
 * fault, si_status at 24 for SIGCHLD). libposix fills si_signo/si_code
 * and the fault address; waitid fills the SIGCHLD words. */
typedef struct {
    int si_signo;
    int si_errno;
    int si_code;
    int __pad0;
    union {
        char __pad[112];
        struct { int si_pid; int si_uid; } _kill;
        struct { void *si_addr; } _sigfault;
        struct { int si_pid; int si_uid; int si_status; } _sigchld;
    } _sifields;
} siginfo_t;
#define si_status _sifields._sigchld.si_status
#define si_pid _sifields._kill.si_pid
#define si_uid _sifields._kill.si_uid
#define si_addr _sifields._sigfault.si_addr
#define SI_USER 0
#define SEGV_MAPERR 1
#define SEGV_ACCERR 2

struct sigaction {
    union {
        void (*sa_handler)(int);
        void (*sa_sigaction)(int, siginfo_t *, void *);
    } __sa_handler;
    sigset_t sa_mask;
    int sa_flags;
};
#define sa_handler __sa_handler.sa_handler
#define sa_sigaction __sa_handler.sa_sigaction

#define SA_NOCLDSTOP 1
#define SA_NOCLDWAIT 2
#define SA_SIGINFO 4
#define SA_ONSTACK 0x08000000
#define SA_RESTART 0x10000000
#define SA_NODEFER 0x40000000
#define SA_RESETHAND 0x80000000
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2

int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
int sigprocmask(int how, const sigset_t *set, sigset_t *old);
int sigpending(sigset_t *set);
int sigsuspend(const sigset_t *set);
int sigemptyset(sigset_t *set);
int sigfillset(sigset_t *set);
int sigaddset(sigset_t *set, int sig);
int sigdelset(sigset_t *set, int sig);
int sigismember(const sigset_t *set, int sig);
int kill(pid_t pid, int sig);
int killpg(pid_t pgrp, int sig);

/* sigsetjmp/siglongjmp (B.3): setjmp/longjmp plus the broker's signal
 * mask — a handler that long-jumps out restores the saved mask (the
 * broker's own restore never ran). savemask != 0 saves it. */
typedef struct {
    jmp_buf __jb;
    unsigned long __mask;
    int __saved;
} __sigjmp_buf;
typedef __sigjmp_buf sigjmp_buf[1];
int sigsetjmp(sigjmp_buf env, int savemask);
void siglongjmp(sigjmp_buf env, int val);
#endif
