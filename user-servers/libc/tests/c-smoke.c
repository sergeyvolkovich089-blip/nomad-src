/*
 * c-smoke: the stand's check of nomad's C runtime (crt1.o + libc.a +
 * libmalloc.a, nothing else). Every line goes to the kernel log; the
 * last one is the verdict: C-SMOKE-OK or C-SMOKE-FAIL.
 */
#include <errno.h>
#include <nomad.h>
#include <math.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures;

#define CHECK(cond)                                                    \
  do {                                                                 \
    if (!(cond)) {                                                     \
      printf("c-smoke FAIL %s:%d %s\n", __FILE__, __LINE__, #cond);    \
      ++failures;                                                      \
    }                                                                  \
  } while (0)

static volatile sig_atomic_t caught;
static void on_signal(int sig) { caught = sig; }

static int ctor_ran;
__attribute__((constructor)) static void ctor(void) { ctor_ran = 1; }

static void at_exit(void) {
  puts(failures == 0 ? "C-SMOKE-OK" : "C-SMOKE-FAIL");
}

static jmp_buf jump;

extern uint64_t __nomad_tranche;
static volatile uint64_t ran_before_start_returned;
static char preempt_stack[16384] __attribute__((aligned(16)));

__attribute__((aligned(16), noreturn))
static void preempt_start_caller(void) {
  ran_before_start_returned = 1;
  nomad_task_exit(0);
}

static void check_preempted_syscall(void) {
  /* The boot tranche lists each role, handle, badge and aux after its header. */
  const uint64_t *tranche = (const uint64_t *)__nomad_tranche;
  nomad_cap_t self_as = 0;
  for (uint64_t i = 0; i < tranche[1]; ++i) {
    const uint64_t *entry = &tranche[2 + 4 * i];
    if (entry[0] == 1) { /* ROLE_SELF_AS */
      self_as = entry[1];
      break;
    }
  }
  CHECK(self_as != 0);
  if (!self_as)
    return;
  int64_t tcb = nomad_task_create(self_as, NOMAD_CAP_REF);
  CHECK(tcb >= 0);
  if (tcb < 0)
    return;
  /* The boot plan runs c-smoke at priority 60. The new task outranks it
   * on the same CPU and must run before TASK_START returns to c-smoke. */
  int64_t worker = nomad_task_ctx_create(tcb, NOMAD_CAP_OWNED, 0);
  CHECK(worker >= 0);
  if (worker >= 0) {
    uint64_t sp = (uint64_t)(preempt_stack + sizeof preempt_stack) - 8;
    int64_t rc = nomad_task_ctx_regs(worker, NOMAD_CAP_OWNED,
        (uint64_t)preempt_start_caller, sp, 0, 0);
    CHECK(rc == 0);
    if (rc == 0) {
      rc = nomad_task_start(worker, NOMAD_CAP_OWNED);
      CHECK(rc == 0);
      CHECK(ran_before_start_returned == 1);
    }
    if (!ran_before_start_returned)
      nomad_task_kill(worker, NOMAD_CAP_OWNED);
    nomad_cap_destroy_owned(worker);
  }
  nomad_cap_destroy_owned(tcb);
}

/* PLAN 5.3: thread upcall. A NULL store faults; the handler (on the alt
 * stack) records what the kernel reported, moves rip past the store and
 * returns through UPCALL_RETURN. */
extern char smoke_resume[];
static volatile unsigned long up_hits, up_reason, up_addr, up_blocked_in;
static char up_alt[16384] __attribute__((aligned(16)));
__attribute__((aligned(16))) static void upcall_entry(unsigned long reason,
                                                       nomad_upcall_frame *f,
                                                       unsigned long addr) {
  up_hits++;
  up_reason = reason;
  up_addr = addr;
  up_blocked_in = (unsigned long)nomad_upcall_block(1); /* already blocked inside */
  f->regs.rip = (unsigned long)smoke_resume;
  nomad_upcall_return(f);
  for (;;) {
  }
}

__attribute__((noinline)) static void fault_store(uint64_t addr) {
  __asm__ volatile("movl $0, (%0)\n\t"
                   ".globl smoke_resume\n"
                   "smoke_resume:" :: "r"(addr) : "memory");
}

/* Native lazy reservation test: one page is present, the other is absent
 * when protection changes. Both must reject writes; a read of the second
 * page must demand-commit a zeroed frame with the new rights. */
static void check_reserved_protect(void) {
  const uint64_t *tranche = (const uint64_t *)__nomad_tranche;
  nomad_cap_t self_as = 0, pool = 0;
  for (uint64_t i = 0; i < tranche[1]; ++i) {
    const uint64_t *entry = &tranche[2 + 4 * i];
    if (entry[0] == 1) self_as = entry[1]; /* ROLE_SELF_AS */
    if (entry[0] == 2 && !pool) pool = entry[1]; /* ROLE_POOL */
  }
  CHECK(self_as && pool);
  if (!self_as || !pool) return;
  const uint64_t va = 0x600000000000ull;
  const uint64_t page = 4096;
  volatile unsigned *a = (volatile unsigned *)va;
  volatile unsigned *b = (volatile unsigned *)(va + page);
  const nomad_rights_t rw = NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE;
  int64_t rc = nomad_mem_reserve(pool, NOMAD_CAP_REF, self_as,
      NOMAD_CAP_REF, va, 2 * page, rw);
  CHECK(rc == 0);
  if (rc != 0) return;
  *a = 0x12345678u;
  rc = nomad_syscall5(NOMAD_SYS_MEM_PROTECT, self_as, NOMAD_CAP_REF,
      va, 2 * page, NOMAD_RIGHT_READ);
  CHECK(rc == 0);
  if (rc == 0) {
    unsigned long before = up_hits;
    fault_store(va);
    CHECK(up_hits == before + 1 && up_addr == va && *a == 0x12345678u);
    fault_store(va + page);
    CHECK(up_hits == before + 2 && up_addr == va + page);
    CHECK(*b == 0);
    fault_store(va + page);
    CHECK(up_hits == before + 3 && up_addr == va + page);
    rc = nomad_syscall5(NOMAD_SYS_MEM_PROTECT, self_as, NOMAD_CAP_REF,
        va, 2 * page, rw);
    CHECK(rc == 0);
    if (rc == 0) {
      *a = 42;
      *b = 43;
      CHECK(*a == 42 && *b == 43);
    }
  }
  CHECK(nomad_mem_unreserve(self_as, NOMAD_CAP_REF, va, 2 * page) == 0);
  if (failures == 0) puts("MEM-RESERVE-PROTECT-OK");
}

int main(int argc, char **argv, char **envp) {
  atexit(at_exit);
  printf("c-smoke: argc=%d\n", argc);
  CHECK(argc == 0 || argv[0] != NULL);
  CHECK(argv[argc] == NULL);
  CHECK(ctor_ran);
  (void)envp;

  /* Formatting and math. */
  char text[64];
  snprintf(text, sizeof text, "%d %.3f %s", 42, sqrt(2.0), "ok");
  CHECK(strcmp(text, "42 1.414 ok") == 0);
  CHECK(fabs(sin(0.5) - 0.479425538604203) < 1e-12);

  /* The heap: small, big, realloc, aligned. */
  char *small = malloc(24);
  char *big = malloc(3 << 20);
  CHECK(small && big);
  memset(big, 0xAB, 3 << 20);
  big = realloc(big, 5 << 20);
  CHECK(big && (unsigned char)big[(3 << 20) - 1] == 0xAB);
  void *aligned = aligned_alloc(4096, 8192);
  CHECK(aligned && ((unsigned long)aligned & 4095) == 0);
  free(small);
  free(big);
  free(aligned);

  /* Signals: synchronous, reset to SIG_DFL before the handler. */
  CHECK(signal(SIGINT, on_signal) == SIG_DFL);
  CHECK(raise(SIGINT) == 0 && caught == SIGINT);
  CHECK(signal(SIGINT, SIG_IGN) == SIG_DFL);
  CHECK(raise(SIGINT) == 0);

  /* Thread upcall: a fault is delivered, repaired and resumed — twice
   * (the block must come back with the frame). */
  CHECK(nomad_thread_upcall_set((void *)upcall_entry, up_alt, sizeof up_alt) == 0);
  fault_store(0);
  CHECK(up_hits == 1 && (up_reason & 0xFFFFFFFF) == 14 && up_addr == 0);
  CHECK(up_blocked_in == 1);
  CHECK(nomad_upcall_block(0) == 0); /* ... and restored on return */
  fault_store(0);
  CHECK(up_hits == 2);
  check_reserved_protect();
  CHECK(nomad_thread_upcall_set(NULL, NULL, 0) == 0);
  check_preempted_syscall();

  /* setjmp/longjmp. */
  volatile int jumped = 0;
  if (setjmp(jump) == 0) {
    jumped = 1;
    longjmp(jump, 7);
  }
  CHECK(jumped == 1);

  /* Time: a clock that moves; UTC when the stand has published it. */
  clock_t c0 = clock();
  for (volatile int i = 0; i < 1000000; ++i)
    ;
  CHECK(clock() >= c0);
  struct timespec res;
  CHECK(timespec_getres(&res, TIME_UTC) == TIME_UTC && res.tv_nsec > 0);
  printf("c-smoke: time=%lld\n", (long long)time(NULL));

  /* Files on the FS service's /tmp. */
  FILE *f = fopen("/tmp/c-smoke.txt", "w");
  CHECK(f != NULL);
  if (f) {
    for (int i = 0; i < 1000; ++i)
      fprintf(f, "line %04d\n", i); /* 10 000 bytes: several pages */
    CHECK(fclose(f) == 0);
  }
  f = fopen("/tmp/c-smoke.txt", "r");
  CHECK(f != NULL);
  if (f) {
    char line[32];
    CHECK(fgets(line, sizeof line, f) && strcmp(line, "line 0000\n") == 0);
    CHECK(fseek(f, 500 * 10, SEEK_SET) == 0);
    CHECK(fgets(line, sizeof line, f) && strcmp(line, "line 0500\n") == 0);
    CHECK(fseek(f, 0, SEEK_END) == 0 && ftell(f) == 10000);
    CHECK(fgetc(f) == EOF && feof(f));
    fclose(f);
  }
  f = fopen("/tmp/c-smoke.txt", "a");
  CHECK(f && fputs("tail\n", f) >= 0 && fclose(f) == 0);
  f = fopen("/tmp/c-smoke.txt", "r");
  if (f) {
    CHECK(fseek(f, -5, SEEK_END) == 0);
    char line[8];
    CHECK(fgets(line, sizeof line, f) && strcmp(line, "tail\n") == 0);
    fclose(f);
  }
  CHECK(fopen("/tmp/c-smoke.txt", "wx") == NULL && errno == EEXIST);
  CHECK(rename("/tmp/c-smoke.txt", "/tmp/./c-smoke-2.txt") == 0);
  CHECK(fopen("/tmp/c-smoke.txt", "r") == NULL && errno == ENOENT);
  CHECK(remove("/tmp/c-smoke-2.txt") == 0);
  CHECK(remove("/tmp/c-smoke-2.txt") != 0);

  /* The environment (empty on a boot-set process). */
  CHECK(getenv("C_SMOKE_SURELY_UNSET") == NULL);

  printf("c-smoke: %d failure(s)\n", failures);
  return failures != 0;
}
