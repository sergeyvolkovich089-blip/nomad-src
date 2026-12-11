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
  puts(failures == 0 ? "POSIX-SMOKE-OK" : "POSIX-SMOKE-FAIL");
  return failures;
}
