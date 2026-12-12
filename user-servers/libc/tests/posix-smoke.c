/*
 * posix-smoke: the stand's check of libposix over the thread upcall
 * (PLAN 5.3). A NULL store faults; the kernel enters libposix's upcall,
 * the broker delivers SIGSEGV to the program's handler (on the alt
 * stack), the handler long-jumps out. Twice (SA_NODEFER: no stuck
 * mask), then the default action: the process dies with 128+SIGSEGV —
 * checked by the launcher, not here (this binary's last words are the
 * verdict line printed BEFORE the fatal fault).
 */
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>

#ifndef SIGSEGV
#define SIGSEGV 11
#endif
#ifndef SA_NODEFER
#define SA_NODEFER 0x40000000
#endif

static jmp_buf jb;
static volatile int hits;
static volatile int last_sig;

static void on_segv(int sig) {
  hits++;
  last_sig = sig;
  longjmp(jb, 1);
}

static volatile int winch;
static void on_winch(int sig) { (void)sig; winch = 1; }

/* B.3 (2026-12-12): SA_SIGINFO + siglongjmp's mask restore. */
static sigjmp_buf sjb;
static volatile int info_sig;
static volatile unsigned long info_addr;
static void on_segv_info(int sig, siginfo_t *si, void *uc) {
  (void)uc;
  info_sig = sig;
  info_addr = (unsigned long)si->si_addr;
  siglongjmp(sjb, 1);
}

int main(void) {
  int failures = 0;
  struct sigaction sa = {0};
  sa.sa_handler = on_segv;
  sa.sa_flags = SA_NODEFER;
  if (sigaction(SIGSEGV, &sa, 0) != 0) {
    puts("posix-smoke: sigaction refused");
    failures++;
  }
  for (int i = 0; i < 2; i++) {
    if (setjmp(jb) == 0) {
      *(volatile int *)0 = 1;
      puts("posix-smoke: the store did not fault");
      failures++;
    }
  }
  if (hits != 2 || last_sig != SIGSEGV) {
    printf("posix-smoke: hits=%d sig=%d\n", hits, last_sig);
    failures++;
  }
  /* Asynchronous delivery: the launcher signals SIGWINCH (quiet default —
   * dropped while no handler exists) into this compute loop; the handler
   * must run WITHOUT any poll point in the loop. */
  struct sigaction wa = {0};
  wa.sa_handler = on_winch;
  if (sigaction(SIGWINCH, &wa, 0) != 0) {
    puts("posix-smoke: sigaction(WINCH) refused");
    failures++;
  }
  puts("posix-smoke: segv part done, spinning for SIGWINCH");
  time_t t0 = time(NULL);
  while (!winch && time(NULL) - t0 < 10) {
    __asm__ volatile("" ::: "memory"); /* a pure compute loop: no libposix call */
  }
  if (!winch) {
    puts("posix-smoke: no asynchronous SIGWINCH within 10 s");
    failures++;
  }
  /* B.3: SA_SIGINFO delivers the siginfo (si_addr=0 for the NULL store);
   * siglongjmp restores the mask the handler wore (no SA_NODEFER here,
   * so SIGSEGV is blocked while it runs — the jump must unblock it). */
  struct sigaction ia = {0};
  ia.sa_sigaction = on_segv_info;
  ia.sa_flags = SA_SIGINFO;
  if (sigaction(SIGSEGV, &ia, 0) != 0) {
    puts("posix-smoke: sigaction(SIGINFO) refused");
    failures++;
  }
  if (sigsetjmp(sjb, 1) == 0) {
    *(volatile int *)0 = 1;
    puts("posix-smoke: the siginfo store did not fault");
    failures++;
  }
  if (info_sig != SIGSEGV || info_addr != 0) {
    printf("posix-smoke: siginfo sig=%d addr=%lu\n", info_sig, info_addr);
    failures++;
  }
  sigset_t cur = 0;
  sigprocmask(SIG_BLOCK, 0, &cur);
  if (sigismember(&cur, SIGSEGV)) {
    puts("posix-smoke: siglongjmp did not restore the mask");
    failures++;
  }
  puts(failures == 0 ? "POSIX-SMOKE-OK" : "POSIX-SMOKE-FAIL");
  return failures;
}
