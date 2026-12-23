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

/* Starts a task that outranks this one (the boot plan runs c-smoke at
 * priority 60). Whether it ran before TASK_START returned here. */
static bool start_outranks_caller(nomad_cap_t self_as) {
  bool first = false;
  ran_before_start_returned = 0;
  int64_t tcb = nomad_task_create(self_as, NOMAD_CAP_REF);
  CHECK(tcb >= 0);
  if (tcb < 0)
    return false;
  int64_t worker = nomad_task_ctx_create(tcb, NOMAD_CAP_OWNED, 0);
  CHECK(worker >= 0);
  if (worker >= 0) {
    uint64_t sp = (uint64_t)(preempt_stack + sizeof preempt_stack) - 8;
    int64_t rc = nomad_task_ctx_regs(worker, NOMAD_CAP_OWNED,
        (uint64_t)preempt_start_caller, sp, 0, 0);
    CHECK(rc == 0);
    if (rc == 0) {
      rc = nomad_task_start(worker, NOMAD_CAP_OWNED);
      first = ran_before_start_returned == 1;
      CHECK(rc == 0);
      /* The next task gets the same stack: this one must be off it. */
      const uint64_t late = nomad_time_now() + nomad_time_freq();
      while (rc == 0 && !ran_before_start_returned && (uint64_t)nomad_time_now() < late)
        nomad_task_yield();
      CHECK(ran_before_start_returned == 1);
    }
    nomad_task_kill(worker, NOMAD_CAP_OWNED);
    nomad_cap_destroy_owned(worker);
  }
  nomad_cap_destroy_owned(tcb);
  return first;
}

/* Sleeps past the scheduler's window of 10 ms. */
static void sleep_a_window(void) {
  int64_t alarm = nomad_sleep_handle_create();
  CHECK(alarm >= 0);
  if (alarm < 0)
    return;
  nomad_sleep_wait_until(alarm, NOMAD_CAP_OWNED, (uint64_t)nomad_time_now() + (uint64_t)nomad_time_freq() / 80);
  nomad_cap_destroy_owned(alarm);
}

/* A syscall that readies a more important task gives it the CPU before
 * it returns. By the scheduler's rules (kernel/NOTES.md) the caller may
 * still go on first: an idle CPU takes the preempted caller at once, and
 * the important classes get 8 ms of every 10 while others wait. With a
 * task this short both are rare, so a late start is tried again in
 * another window. */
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
  bool first = false;
  for (int i = 0; i < 20 && !first; i++) {
    if (i != 0)
      sleep_a_window();
    first = start_outranks_caller(self_as);
  }
  CHECK(first);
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

/* A thread lent to another process (WORKER_DONATE): it comes back by
 * itself with a status, or is recalled; a kick waits until it is home; it
 * may die there, and its host may die under it. The other process is one
 * page of code and one of stack, so no server has to take part. */
static nomad_cap_t lend_badged, lend_plain;
static volatile int64_t lend_status[3];
static volatile unsigned lend_stage, lend_kicks, lend_kicked_at;
static char lend_stack[16384] __attribute__((aligned(16)));
static char lend_alt[16384] __attribute__((aligned(16)));

enum { LEND_NEW, LEND_AWAY, LEND_RECALLED, LEND_HOME };

/* The host registers `entry` for lent threads and idles. */
static const unsigned char lend_host[] = {
    0xBF, 0x40, 0x00, 0x40, 0x00,                                        /* mov edi, entry */
    0xBE, 0xF8, 0x0F, 0x60, 0x00,                                        /* mov esi, stack top - 8 */
    0xB8, NOMAD_SYS_IPC_UPCALL_REGISTER, 0, 0, 0, 0x0F, 0x05,            /* syscall */
    0xB8, NOMAD_SYS_TASK_YIELD, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xF7,         /* 1: yield; jmp 1b */
};
/* rdi is the badge: 0 keeps the thread for ever, else it is the status. */
static const unsigned char lend_entry[] = {
    0x48, 0x85, 0xFF, 0x74, 0xFE,                                        /* test rdi, rdi; 1: jz 1b */
    0xB8, NOMAD_SYS_IPC_WORKER_RETURN, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE,
};

__attribute__((aligned(16))) static void lend_kicked(unsigned long reason, nomad_upcall_frame *f,
                                                      unsigned long addr) {
  (void)reason;
  (void)addr;
  lend_kicks++;
  lend_kicked_at = lend_stage;
  nomad_upcall_return(f);
  for (;;) {
  }
}

__attribute__((aligned(16), noreturn)) static void lend_twice_then_stay(void) {
  do { /* until the host has registered its entry */
    lend_status[0] = nomad_worker_donate(lend_badged, NOMAD_CAP_REF);
  } while (lend_status[0] == -NOMAD_E_IPC_NO_UPCALL && nomad_task_yield() == 0);
  lend_status[1] = nomad_worker_donate(lend_badged, NOMAD_CAP_REF);
  nomad_thread_upcall_set((void *)lend_kicked, lend_alt, sizeof lend_alt);
  lend_stage = LEND_AWAY;
  lend_status[2] = nomad_worker_donate(lend_plain, NOMAD_CAP_OWNED);
  lend_stage = LEND_HOME;
  nomad_task_exit(0);
  for (;;) {
  }
}

__attribute__((aligned(16), noreturn)) static void lend_and_stay(void) {
  lend_stage = LEND_AWAY;
  lend_status[2] = nomad_worker_donate(lend_plain, NOMAD_CAP_OWNED);
  lend_stage = LEND_HOME;
  nomad_task_exit(0);
  for (;;) {
  }
}

static void nap_ms(unsigned ms) {
  static nomad_cap_t alarm;
  if (!alarm)
    alarm = nomad_sleep_handle_create();
  clock_t until = clock() + (clock_t)ms * (CLOCKS_PER_SEC / 1000);
  do
    nomad_sleep_wait_until(alarm, NOMAD_CAP_OWNED, (uint64_t)nomad_time_now() + 1000000);
  while (clock() < until);
}

static int reached(unsigned stage) {
  for (int i = 0; i < 3000 && lend_stage != stage; ++i)
    nap_ms(1);
  return lend_stage == stage;
}

static nomad_cap_t start_lender(nomad_cap_t program, void (*entry)(void)) {
  lend_stage = LEND_NEW;
  int64_t t = nomad_task_ctx_create(program, NOMAD_CAP_OWNED, 120);
  CHECK(t >= 0);
  CHECK(nomad_task_ctx_regs(t, NOMAD_CAP_OWNED, (uint64_t)entry,
                            (uint64_t)(lend_stack + sizeof lend_stack) - 8, 0, 0) == 0);
  CHECK(nomad_task_start(t, NOMAD_CAP_OWNED) == 0);
  return t;
}

static void check_lending(void) {
  const uint64_t *tranche = (const uint64_t *)__nomad_tranche;
  nomad_cap_t self_as = 0, pool = 0, group = 0;
  for (uint64_t i = 0; i < tranche[1]; ++i) {
    const uint64_t *entry = &tranche[2 + 4 * i];
    if (entry[0] == 1) self_as = entry[1]; /* ROLE_SELF_AS */
    if (entry[0] == 2 && !pool) pool = entry[1]; /* ROLE_POOL */
    if (entry[0] == 11) group = entry[1]; /* ROLE_GROUP */
  }
  if (!group) {
    puts("c-smoke: no group, lending not checked");
    return;
  }
  const uint64_t page = 4096, window = 0x500000000000ull, code = 0x400000, stack = 0x600000;
  const nomad_rights_t rw = NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE;
  int before = failures;
  int64_t host = nomad_as_create(group, NOMAD_CAP_REF);
  CHECK(host >= 0);
  CHECK(nomad_mem_anon(pool, NOMAD_CAP_REF, self_as, NOMAD_CAP_REF, window, page, rw) == 0);
  if (failures != before)
    return;
  memcpy((void *)window, lend_host, sizeof lend_host);
  memcpy((void *)(window + 0x40), lend_entry, sizeof lend_entry);
  CHECK(nomad_mem_move(self_as, NOMAD_CAP_REF, host, NOMAD_CAP_OWNED, window, code, page,
                       NOMAD_RIGHT_READ | NOMAD_RIGHT_EXEC) == 0);
  CHECK(nomad_mem_anon(pool, NOMAD_CAP_REF, host, NOMAD_CAP_OWNED, stack, page, rw) == 0);
  int64_t host_program = nomad_task_create(host, NOMAD_CAP_OWNED);
  int64_t host_thread = nomad_task_ctx_create(host_program, NOMAD_CAP_OWNED, 120);
  CHECK(nomad_task_ctx_regs(host_thread, NOMAD_CAP_OWNED, code, stack + 0x800, 0, 0) == 0);
  CHECK(nomad_task_start(host_thread, NOMAD_CAP_OWNED) == 0);
  lend_plain = host;
  lend_badged = nomad_cap_mint(host, NOMAD_CAP_OWNED, NOMAD_RIGHT_DONATE, 77);
  int64_t program = nomad_task_create(self_as, NOMAD_CAP_REF);
  CHECK((int64_t)lend_badged >= 0 && program >= 0);

  /* There and back twice; away, kicked, recalled. */
  nomad_cap_t lender = start_lender(program, lend_twice_then_stay);
  CHECK(reached(LEND_AWAY));
  CHECK(lend_status[0] == 77 && lend_status[1] == 77);
  nap_ms(20);
  CHECK(nomad_task_kick(lender, NOMAD_CAP_OWNED) == 0);
  nap_ms(20);
  CHECK(lend_kicks == 0 && lend_stage == LEND_AWAY);
  lend_stage = LEND_RECALLED;
  CHECK(nomad_worker_recall(lender, NOMAD_CAP_OWNED) == 0);
  CHECK(reached(LEND_HOME));
  CHECK(lend_status[2] == 0 && lend_kicks == 1 && lend_kicked_at == LEND_RECALLED);
  nomad_cap_destroy_owned(lender);

  /* Killed while away: the loan ends, the host lives on. */
  for (int round = 0; round < 8; ++round) {
    lender = start_lender(program, lend_and_stay);
    CHECK(reached(LEND_AWAY));
    nap_ms(round % 4);
    CHECK(nomad_task_kill(lender, NOMAD_CAP_OWNED) == 0);
    nap_ms(4);
    CHECK(lend_stage == LEND_AWAY);
    nomad_cap_destroy_owned(lender);
  }

  /* The host's own thread dies: its memory stays until the lent one has
   * left, then the process is gone. */
  lender = start_lender(program, lend_and_stay);
  CHECK(reached(LEND_AWAY));
  nap_ms(5);
  CHECK(nomad_task_kill(host_thread, NOMAD_CAP_OWNED) == 0);
  nap_ms(20);
  CHECK(lend_stage == LEND_AWAY);
  CHECK(nomad_worker_recall(lender, NOMAD_CAP_OWNED) == 0);
  CHECK(reached(LEND_HOME));
  CHECK(nomad_worker_donate(lend_plain, NOMAD_CAP_OWNED) < 0);
  nomad_cap_destroy_owned(lender);
  if (failures == before)
    puts("c-smoke: lending ok");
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
  check_lending();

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
