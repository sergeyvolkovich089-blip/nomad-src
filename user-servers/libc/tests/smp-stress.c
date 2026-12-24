/*
 * smp-stress: many threads and several processes of one program work the
 * kernel's cross-CPU paths at the same time, and check what they see:
 *
 *   remap    a page whose frame is changed while other CPUs use it
 *   protect  a page that becomes read-only and writable again
 *   revoke   a frame whose capability goes while it is mapped and in use
 *   move     anonymous pages that are moved away or given back
 *   fill     frames that come back from the pool: zeroed, and nobody's else
 *   touch    the first touch of a reserved page by several threads at once
 *   pump     blocking IPC with several senders and receivers, interrupted
 *   caps     capabilities in messages, revoked on their way
 *   victims  processes that are killed in the middle of all that
 *   kick     TASK_KICK: every kick is seen
 *   lend     threads lent to a process, returned, recalled, killed
 *   fpu      vector registers across a stop on a fault, and preemption
 *   timer    short sleeps
 *
 * A stale translation is detected and not just survived: the frame behind
 * it is poisoned or belongs to somebody else by then. After every round
 * the frames, the pool and the quotas are back where the first one left
 * them. The last line is the verdict: SMP-STRESS-OK or SMP-STRESS-FAIL.
 * What only the kernel sees (`tlb: shootdown barrier TIMEOUT`) is in its
 * log; scripts/smp_stress.py looks there too.
 */
#include <nomad.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define PAGE 4096ull
#define ROUNDS 5
#define WARM_SECONDS 3
#define SECONDS 12
#define HANG_SECONDS 40

#define R NOMAD_RIGHT_READ
#define RW (NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE)
#define RX (NOMAD_RIGHT_READ | NOMAD_RIGHT_EXEC)
#define OWN NOMAD_CAP_OWNED
#define REF NOMAD_CAP_REF

typedef _Atomic uint64_t word;

/* Address map of this process: one window per user, far from the rest. */
#define ARENA 0x510000000000ull
#define WINDOW(n) (0x520000000000ull + (uint64_t)(n) * 0x10000000ull)

static nomad_cap_t self_as, pool, group, self_tcb, exits;
static uint64_t ticks_per_second;
static word stop, failures;
static struct {
  const char *what;
  uint64_t a, b;
} failure[16];

/* One line for the kernel's log, which takes 32 bytes at a time and mixes
 * them with what others say: "~+" starts a part, "~." the last one. The
 * script puts them together again. */
static void say(const char *format, ...) {
  char line[600];
  va_list args;
  va_start(args, format);
  vsnprintf(line, sizeof line, format, args);
  va_end(args);
  const char *rest = line;
  do {
    char part[32];
    snprintf(part, sizeof part, "~%c%.26s", strlen(rest) > 26 ? '+' : '.', rest);
    rest += strlen(part) - 2;
    nomad_log(part);
  } while (*rest);
}

static void fail(const char *what, uint64_t a, uint64_t b) {
  uint64_t n = atomic_fetch_add(&failures, 1);
  if (n < 16) {
    failure[n].a = a;
    failure[n].b = b;
    failure[n].what = what;
  }
  atomic_store(&stop, 1);
}

#define MUST(what, call)              \
  ({                                  \
    int64_t rc_ = (int64_t)(call);    \
    if (rc_ < 0)                      \
      fail(what, (uint64_t)-rc_, __LINE__); \
    rc_;                              \
  })

/* --- threads ------------------------------------------------------------ */

#define STACK 16384ull
#define ALT 8192ull
#define WORKERS 64

typedef struct worker {
  const char *name;
  void (*run)(struct worker *);
  uint64_t arg;
  word beats, at, kicks_wanted, kicks_seen;
  nomad_cap_t task, alarm;
  uint64_t rng, last_beats, last_beat_time;
  bool exited;
} worker;

static worker workers[WORKERS];
static unsigned worker_count;

/* Where a thread is, for the report about one that hangs. */
#define AT(w) atomic_store_explicit(&(w)->at, __LINE__, memory_order_relaxed)
#define BEAT(w) atomic_fetch_add_explicit(&(w)->beats, 1, memory_order_relaxed)

static uint64_t now(void) { return (uint64_t)nomad_time_now(); }

static uint64_t rnd(worker *w) {
  w->rng ^= w->rng << 13;
  w->rng ^= w->rng >> 7;
  w->rng ^= w->rng << 17;
  return w->rng;
}

static void nap(worker *w, uint64_t microseconds) {
  nomad_sleep_wait_until(w->alarm, OWN, now() + ticks_per_second / 1000000 * microseconds);
}

/* Nothing, a few instructions, a yield or a short sleep. */
static void dawdle(worker *w) {
  uint64_t r = rnd(w);
  if (r % 16 == 0)
    nap(w, (r >> 8) % 1500);
  else if (r % 4 == 0)
    nomad_task_yield();
  else
    for (volatile unsigned i = 0; i < (r >> 8) % 600; ++i)
      ;
}

/* Accesses that may fault: 0, or 1 if there is no such page or right. */
extern int probe_load(const volatile void *at, uint64_t *out);
extern int probe_store(volatile void *at, uint64_t value);
extern int probe_add(volatile void *at, uint64_t value);
extern char probe_load_at[], probe_store_at[], probe_add_at[], probe_faulted[];
__asm__(".text\n"
        "probe_load:\n probe_load_at: mov (%rdi), %rax\n mov %rax, (%rsi)\n xor %eax, %eax\n ret\n"
        "probe_store:\n probe_store_at: mov %rsi, (%rdi)\n xor %eax, %eax\n ret\n"
        "probe_add:\n probe_add_at: lock add %rsi, (%rdi)\n xor %eax, %eax\n ret\n"
        "probe_faulted: mov $1, %eax\n ret\n");

__attribute__((aligned(16))) static void on_upcall(uint64_t reason, nomad_upcall_frame *f, uint64_t addr) {
  worker *w = *(worker **)((uint64_t)__builtin_frame_address(0) & ~(ALT - 1));
  uint64_t rip = f->regs.rip;
  if ((uint32_t)reason == NOMAD_UPCALL_KICK) {
    atomic_store(&w->kicks_seen, atomic_load(&w->kicks_wanted));
  } else if ((uint32_t)reason == 14 &&
             (rip == (uint64_t)probe_load_at || rip == (uint64_t)probe_store_at || rip == (uint64_t)probe_add_at)) {
    f->regs.rip = (uint64_t)probe_faulted;
  } else {
    fail("a fault nobody expected (rip, address)", rip, addr);
    nomad_task_exit(1);
  }
  nomad_upcall_return(f);
  __builtin_trap();
}

static uint64_t alt_of(unsigned i) { return ARENA + i * ALT; }
static uint64_t stack_of(unsigned i) { return ARENA + WORKERS * ALT + i * STACK; }

__attribute__((aligned(16), noreturn)) static void worker_main(worker *w) {
  uint64_t alt = alt_of((unsigned)(w - workers));
  *(worker **)alt = w;
  /* The first words of the alternate stack name its thread. */
  MUST("upcall", nomad_thread_upcall_set((void *)on_upcall, (void *)(alt + 64), ALT - 64));
  w->alarm = (nomad_cap_t)MUST("alarm", nomad_sleep_handle_create());
  w->run(w);
  nomad_cap_destroy_owned(w->alarm);
  nomad_task_exit(0);
}

static nomad_cap_t thread(nomad_cap_t tcb, void *entry, uint64_t stack_top, uint64_t a, uint64_t b, uint64_t prio) {
  nomad_cap_t task = (nomad_cap_t)MUST("context", nomad_task_ctx_create(tcb, OWN, prio));
  MUST("registers", nomad_task_ctx_regs(task, OWN, (uint64_t)entry, stack_top - 8, a, b));
  return task;
}

static uint64_t hire_priority = 120;
static worker *hire(const char *name, void (*run)(worker *), uint64_t arg) {
  worker *w = &workers[worker_count];
  uint64_t seed;
  nomad_random(&seed, sizeof seed);
  *w = (worker){.name = name, .run = run, .arg = arg, .rng = seed | 1};
  w->task = thread(self_tcb, worker_main, stack_of(worker_count) + STACK, (uint64_t)w, 0, hire_priority);
  MUST("exit bind", nomad_task_exit_bind(w->task, OWN, exits, OWN, worker_count + 1));
  ++worker_count;
  return w;
}

/* --- memory -------------------------------------------------------------- */

static int64_t unmap(uint64_t va, uint64_t len) {
  return nomad_syscall4(NOMAD_SYS_MEM_UNMAP, self_as, REF, va, len);
}
static int64_t protect(uint64_t va, uint64_t len, nomad_rights_t rights) {
  return nomad_syscall5(NOMAD_SYS_MEM_PROTECT, self_as, REF, va, len, rights);
}
static int64_t anon(uint64_t va, uint64_t len) { return nomad_mem_anon(pool, OWN, self_as, REF, va, len, RW); }

static volatile uint64_t *at(uint64_t va, uint64_t page, uint64_t index) {
  return (volatile uint64_t *)(va + page * PAGE) + index;
}

#define POISON 0xDEADDEADDEADDEADull
#define TAG 0x5A5A000000000000ull

/* A window whose pages change under those who use it. Word 0 of a page is
 * its generation, word 1 is scribbled over by the users. */
typedef struct {
  uint64_t va, pages;
  word published; /* everything older has been taken away */
  nomad_cap_t frame[4];
} area;
static area remapped[2], moved, revoked;

/* What a user of an area does; `zero`: a page may still be blank. */
static void use_area(worker *w, area *a, bool zero) {
  while (!atomic_load(&stop)) {
    AT(w);
    for (int i = 0; i < 200; ++i) {
      uint64_t page = rnd(w) % a->pages, seen, oldest = atomic_load(&a->published);
      if (probe_load(at(a->va, page, 0), &seen) == 0 && !(zero && seen == 0) && (seen == POISON || seen < oldest))
        fail("a stale page was read (seen, oldest)", seen, oldest);
      if (i % 4 == 0)
        probe_store(at(a->va, page, 1), rnd(w));
    }
    BEAT(w);
    dawdle(w);
  }
}
static void remap_user(worker *w) { use_area(w, &remapped[w->arg], false); }
static void move_user(worker *w) { use_area(w, &moved, true); }
static void revoke_user(worker *w) { use_area(w, &revoked, true); }

/* Poisons pages nobody can reach any more, then looks for late stores. */
static void nobody_writes(worker *w, uint64_t va, uint64_t pages) {
  uint64_t before[8];
  for (uint64_t p = 0; p < pages; ++p)
    *at(va, p, 0) = POISON;
  for (uint64_t p = 0; p < pages && p < 8; ++p)
    before[p] = *at(va, p, 1);
  dawdle(w);
  for (uint64_t p = 0; p < pages && p < 8; ++p)
    if (*at(va, p, 1) != before[p])
      fail("a stale page was written (page, pages)", p, pages);
}

static void remap_owner(worker *w) {
  area *a = &remapped[w->arg];
  uint64_t alias = a->va + 0x4000000, len = a->pages * PAGE, order = (uint64_t)__builtin_ctzll(a->pages);
  for (unsigned i = 0; i < 4; ++i) {
    a->frame[i] = (nomad_cap_t)MUST("frame", nomad_mem_alloc(pool, order));
    MUST("alias", nomad_mem_map(a->frame[i], OWN, self_as, REF, alias + i * len, RW));
  }
  unsigned current = 0;
  for (uint64_t generation = TAG + 1; !atomic_load(&stop); ++generation) {
    unsigned next = (current + 1) % 4;
    AT(w);
    for (uint64_t p = 0; p < a->pages; ++p)
      *at(alias + next * len, p, 0) = generation;
    if (generation != TAG + 1) {
      MUST("unmap", unmap(a->va, len));
      AT(w);
      nobody_writes(w, alias + current * len, a->pages);
    }
    AT(w);
    MUST("map", nomad_mem_map(a->frame[next], OWN, self_as, REF, a->va, RW));
    atomic_store(&a->published, generation);
    current = next;
    BEAT(w);
    dawdle(w);
  }
  unmap(a->va, len);
  for (unsigned i = 0; i < 4; ++i) {
    MUST("unalias", unmap(alias + i * len, len));
    MUST("free", nomad_cap_destroy_owned(a->frame[i]));
  }
}

static void move_owner(worker *w) {
  area *a = &moved;
  uint64_t aside = a->va + 0x4000000, len = a->pages * PAGE;
  for (uint64_t generation = TAG + 1; !atomic_load(&stop); ++generation) {
    AT(w);
    if (MUST("anon", anon(a->va, len)) < 0)
      return;
    for (uint64_t p = 0; p < a->pages; ++p)
      *at(a->va, p, 0) = generation;
    atomic_store(&a->published, generation);
    dawdle(w);
    if (rnd(w) % 3) {
      AT(w);
      MUST("move", nomad_mem_move(self_as, REF, self_as, REF, a->va, aside, len, RW));
      nobody_writes(w, aside, a->pages);
      MUST("unmap moved", unmap(aside, len));
    } else {
      AT(w);
      MUST("unmap anon", unmap(a->va, len)); /* the pool has them now: see `fill` */
    }
    BEAT(w);
  }
}

/* The kernel finds the mappings of a dying frame itself; the pages go to
 * the pool, so a late store shows up in somebody's blank page. */
static void revoke_owner(worker *w) {
  area *a = &revoked;
  uint64_t aside = a->va + 0x4000000, len = a->pages * PAGE, order = (uint64_t)__builtin_ctzll(a->pages), ignored;
  for (uint64_t generation = TAG + 1; !atomic_load(&stop); ++generation) {
    AT(w);
    nomad_cap_t frame = (nomad_cap_t)MUST("frame", nomad_mem_alloc(pool, order));
    if ((int64_t)frame < 0)
      return;
    MUST("map", nomad_mem_map(frame, OWN, self_as, REF, a->va, RW));
    MUST("map", nomad_mem_map(frame, OWN, self_as, REF, aside, R));
    for (uint64_t p = 0; p < a->pages; ++p)
      *at(a->va, p, 0) = generation;
    atomic_store(&a->published, generation);
    dawdle(w);
    AT(w);
    MUST("frame destroy", nomad_cap_destroy_owned(frame));
    for (uint64_t p = 0; p < a->pages; ++p)
      if (probe_load(at(a->va, p, 0), &ignored) == 0 || probe_load(at(aside, p, 0), &ignored) == 0)
        fail("a page outlived its frame (page, generation)", p, generation);
    BEAT(w);
  }
}

static uint64_t protected_va;
static word protect_phase; /* odd: the page may be read-only */
static void protect_owner(worker *w) {
  uint64_t va = protected_va, len = 4 * PAGE;
  MUST("anon", anon(va, len));
  while (!atomic_load(&stop)) {
    uint64_t before[4];
    AT(w);
    atomic_fetch_add(&protect_phase, 1);
    MUST("protect", protect(va, len, R));
    for (int p = 0; p < 4; ++p)
      before[p] = *at(va, p, 0);
    dawdle(w);
    for (int p = 0; p < 4; ++p)
      if (*at(va, p, 0) != before[p])
        fail("a read-only page was written (page, value)", p, *at(va, p, 0));
    if (probe_store(at(va, 1, 1), 1) == 0)
      fail("a read-only page took a store", 0, 0);
    AT(w);
    MUST("unprotect", protect(va, len, RW));
    atomic_fetch_add(&protect_phase, 1);
    dawdle(w);
    BEAT(w);
  }
  MUST("unmap", unmap(va, len));
}
static void protect_user(worker *w) {
  while (!atomic_load(&stop)) {
    AT(w);
    for (int i = 0; i < 200; ++i) {
      uint64_t phase = atomic_load(&protect_phase);
      if (probe_add(at(protected_va, rnd(w) % 4, 0), 1) && phase != 0 && phase % 2 == 0 &&
          atomic_load(&protect_phase) == phase && !atomic_load(&stop))
        fail("a writable page refused a store (phase)", phase, 0);
    }
    BEAT(w);
    dawdle(w);
  }
}

/* Takes pages, fills them, gives them back. */
static void filler(worker *w) {
  uint64_t va = WINDOW(8 + w->arg);
  for (uint64_t n = 1; !atomic_load(&stop); ++n) {
    uint64_t pages = 1 + rnd(w) % 24, mark = (w->arg + 1) << 48 | n;
    AT(w);
    if (MUST("anon", anon(va, pages * PAGE)) < 0)
      return;
    for (uint64_t p = 0; p < pages; ++p)
      for (uint64_t i = 0; i < 512; i += 1 + p % 3) {
        if (*at(va, p, i) != 0)
          fail("a new page is not blank (value, index)", *at(va, p, i), i);
        *at(va, p, i) = mark;
      }
    dawdle(w);
    for (uint64_t p = 0; p < pages; ++p)
      for (uint64_t i = 0; i < 512; i += 1 + p % 3)
        if (*at(va, p, i) != mark)
          fail("somebody wrote into a page of mine (value, index)", *at(va, p, i), i);
    AT(w);
    MUST("unmap", unmap(va, pages * PAGE));
    BEAT(w);
  }
}

#define TOUCHERS 3
#define TOUCH_PAGES 32
static uint64_t touch_va;
static word touch_epoch, touch_done;
static void touch_owner(worker *w) {
  while (!atomic_load(&stop)) {
    AT(w);
    if (MUST("reserve", nomad_mem_reserve(pool, OWN, self_as, REF, touch_va, TOUCH_PAGES * PAGE, RW)) < 0)
      return;
    atomic_store(&touch_done, 0);
    atomic_fetch_add(&touch_epoch, 1);
    while (atomic_load(&touch_done) != TOUCHERS && !atomic_load(&stop))
      nomad_task_yield();
    for (uint64_t p = 0; p < TOUCH_PAGES && atomic_load(&touch_done) == TOUCHERS; ++p)
      if (*at(touch_va, p, 0) != TOUCHERS)
        fail("a first touch was lost (page, count)", p, *at(touch_va, p, 0));
    AT(w);
    MUST("unreserve", nomad_mem_unreserve(self_as, REF, touch_va, TOUCH_PAGES * PAGE));
    BEAT(w);
    dawdle(w);
  }
}
static void toucher(worker *w) {
  uint64_t seen = w->arg;
  while (!atomic_load(&stop)) {
    AT(w);
    uint64_t epoch = atomic_load(&touch_epoch), ignored;
    if (epoch == seen) { /* reads while it is being taken away */
      probe_load(at(touch_va, rnd(w) % TOUCH_PAGES, 8), &ignored);
      nomad_task_yield();
      BEAT(w);
      continue;
    }
    seen = epoch;
    uint64_t first = rnd(w);
    for (uint64_t i = 0; i < TOUCH_PAGES; ++i)
      if (probe_add(at(touch_va, (first + i) % TOUCH_PAGES, 0), 1) && !atomic_load(&stop))
        fail("a reserved page refused its first touch", i, epoch);
    atomic_fetch_add(&touch_done, 1);
    BEAT(w);
  }
}

/* --- IPC ------------------------------------------------------------------ */

static nomad_cap_t pump;
static worker *pumpers[4];
static word pumped_in, pumped_out, pumped_in_sum, pumped_out_sum, pump_senders;
static void pump_sender(worker *w) {
  for (uint64_t n = 1; !atomic_load(&stop); ++n) {
    uint64_t value = w->arg * 1000000007 + n;
    int64_t rc;
    AT(w);
    while ((rc = nomad_ipc_send(pump, OWN, value)) == -NOMAD_E_IPC_INTERRUPTED)
      ;
    if (MUST("send", rc) < 0)
      break;
    atomic_fetch_add(&pumped_in, 1);
    atomic_fetch_add(&pumped_in_sum, value);
    BEAT(w);
    if (rnd(w) % 8 == 0)
      dawdle(w);
  }
  if (atomic_fetch_sub(&pump_senders, 1) == 1)
    MUST("close", nomad_ipc_channel_close(pump, OWN));
}
static void pump_receiver(worker *w) {
  for (;;) {
    uint64_t badge;
    AT(w);
    int64_t value = nomad_ipc_recv(pump, OWN, &badge);
    if (value == -NOMAD_E_IPC_INTERRUPTED)
      continue;
    if (value == -NOMAD_E_IPC_CLOSED)
      return; /* the last sender closed it; what was sent has been read */
    if (MUST("receive", value) < 0)
      return;
    atomic_fetch_add(&pumped_out, 1);
    atomic_fetch_add(&pumped_out_sum, (uint64_t)value);
    BEAT(w);
    if (rnd(w) % 8 == 0)
      dawdle(w);
  }
}
static void pump_interrupter(worker *w) {
  while (!atomic_load(&stop)) {
    AT(w);
    nomad_task_interrupt(pumpers[rnd(w) % 4]->task, OWN);
    BEAT(w);
    dawdle(w);
  }
}

/* Capabilities on their way while their object is revoked. The receivers
 * are a thread here and one in every victim. */
static nomad_cap_t parcels;
static void parcel_sender(worker *w) {
  while (!atomic_load(&stop)) {
    AT(w);
    int64_t object = MUST("parcel", nomad_sleep_handle_create());
    if (object < 0)
      return;
    for (int i = 0; i < 3; ++i) {
      int64_t lent = MUST("mint", nomad_cap_mint(object, OWN, NOMAD_RIGHT_SIGNAL | NOMAD_RIGHT_TRANSFER, 7));
      bool wait = rnd(w) % 2;
      int64_t rc;
      do
        rc = nomad_syscall6(wait ? NOMAD_SYS_IPC_SEND : NOMAD_SYS_IPC_TRY_SEND, parcels, OWN, 1, (uint64_t)lent, REF, 0);
      while (rc == -NOMAD_E_IPC_INTERRUPTED);
      if (rc == -NOMAD_E_IPC_WOULD_BLOCK)
        MUST("a refused cap is still here", nomad_cap_destroy(lent));
      else if (rc != -NOMAD_E_IPC_CLOSED)
        MUST("parcel send", rc);
    }
    dawdle(w);
    AT(w);
    MUST("revoke", nomad_cap_revoke(object));
    BEAT(w);
  }
  MUST("close", nomad_ipc_channel_close(parcels, OWN));
}
static void parcel_receiver(worker *w) {
  uint64_t caps[5], badge;
  for (;;) {
    AT(w);
    int64_t rc = nomad_ipc_recv_buf(parcels, OWN, (uint64_t)caps, 5, &badge);
    if (rc == -NOMAD_E_IPC_CLOSED)
      return;
    if (MUST("parcel receive", rc) < 0)
      return;
    for (uint64_t i = 0; i < caps[0] && i < 4; ++i) {
      nomad_sleep_wake(caps[1 + i], REF, 1);
      nomad_cap_destroy(caps[1 + i]); /* it may be revoked by now */
    }
    BEAT(w);
  }
}

/* --- processes that get killed --------------------------------------------- */

typedef struct {
  nomad_cap_t self, pool, parcels, noise; /* the victim's handles */
  word beats[4], error;
} brief;

#define VICTIM_CODE 0x400000ull
#define VICTIM_STACK 0x600000ull
#define VICTIM_BRIEF 0x800000ull
#define VICTIM_PLAY 0x10000000ull

/* Runs in another process at another address: no calls, no constants. */
#define IN_VICTIM __attribute__((section("victim_text"), noinline, used, noreturn))
extern char __start_victim_text[], __stop_victim_text[];

#define SYS6(n, a, b, c, d, e, f)                                                                \
  ({                                                                                             \
    register uint64_t r10_ __asm__("r10") = (uint64_t)(d);                                       \
    register uint64_t r8_ __asm__("r8") = (uint64_t)(e);                                         \
    register uint64_t r9_ __asm__("r9") = (uint64_t)(f);                                         \
    int64_t rax_;                                                                                \
    __asm__ volatile("syscall" : "=a"(rax_) : "a"((uint64_t)(n)), "D"((uint64_t)(a)),            \
                     "S"((uint64_t)(b)), "d"((uint64_t)(c)), "r"(r10_), "r"(r8_), "r"(r9_)       \
                     : "rcx", "r11", "memory");                                                  \
    rax_;                                                                                        \
  })

/* Maps, protects and unmaps next to its siblings: every step is a
 * shootdown for the CPUs they run on, and the kill comes in any of them. */
IN_VICTIM static void victim_maps(brief *b, uint64_t index) {
  uint64_t va = VICTIM_PLAY + index * 0x100000, len = 4 * PAGE;
  for (uint64_t n = 1;; ++n) {
    volatile uint64_t *page = (volatile uint64_t *)va;
    int64_t rc = SYS6(n % 3 ? NOMAD_SYS_MEM_ANON : NOMAD_SYS_MEM_RESERVE, b->pool, REF | REF << 8, b->self, va, len, RW);
    if (rc != 0)
      atomic_store(&b->error, (uint64_t)-rc | 1ull << 32);
    for (uint64_t p = 0; p < 4; ++p) {
      if (page[p * 512] != 0)
        atomic_store(&b->error, 2ull << 32);
      page[p * 512] = n;
    }
    rc = SYS6(NOMAD_SYS_MEM_PROTECT, b->self, REF, va, len, R, 0);
    if (rc != 0)
      atomic_store(&b->error, (uint64_t)-rc | 3ull << 32);
    for (uint64_t p = 0; p < 4; ++p)
      if (page[p * 512] != n)
        atomic_store(&b->error, 4ull << 32);
    rc = SYS6(n % 3 ? NOMAD_SYS_MEM_UNMAP : NOMAD_SYS_MEM_UNRESERVE, b->self, REF, va, len, 0, 0);
    if (rc != 0)
      atomic_store(&b->error, (uint64_t)-rc | 5ull << 32);
    atomic_fetch_add(&b->beats[index], 1);
  }
}

IN_VICTIM static void victim_receives(brief *b, uint64_t index) {
  for (;;) {
    uint64_t caps[5];
    int64_t rc = SYS6(NOMAD_SYS_IPC_RECV, b->parcels, REF, caps, 5, 0, 0);
    if (rc < 0)
      SYS6(NOMAD_SYS_TASK_YIELD, 0, 0, 0, 0, 0, 0); /* closed: the round ends */
    for (uint64_t i = 0; rc >= 0 && i < caps[0] && i < 4; ++i)
      SYS6(NOMAD_SYS_CAP_DESTROY, caps[1 + i], 0, 0, 0, 0, 0);
    atomic_fetch_add(&b->beats[index], 1);
  }
}

/* Sends to a channel of its own process's group, sleeps, starts over. */
IN_VICTIM static void victim_sends(brief *b, uint64_t index) {
  for (;;) {
    int64_t channel = SYS6(NOMAD_SYS_IPC_CHANNEL_CREATE, 2, 0, 0, 0, 0, 0);
    if (channel < 0)
      atomic_store(&b->error, (uint64_t)-channel | 6ull << 32);
    SYS6(NOMAD_SYS_IPC_TRY_SEND, channel, OWN, 1, 0, 0, 0);
    SYS6(NOMAD_SYS_IPC_TRY_SEND, channel, OWN, 2, 0, 0, 0);
    int64_t got = SYS6(NOMAD_SYS_IPC_RECV, channel, OWN, 0, 0, 0, 0);
    if (got != 1)
      atomic_store(&b->error, 7ull << 32);
    SYS6(NOMAD_SYS_SLEEP_WAKE, b->noise, REF, 1, 0, 0, 0);
    SYS6(NOMAD_SYS_CAP_REVOKE, channel, 0, 0, 0, 0, 0);
    atomic_fetch_add(&b->beats[index], 1);
  }
}

static nomad_cap_t victim_code;
static uint64_t in_victim(void *f) { return VICTIM_CODE + ((char *)f - __start_victim_text); }

/* Usage of the group's resources, without its limits. */
static uint64_t usage_of(nomad_cap_t g, enum nomad_cap_kind kind, uint64_t quota) {
  uint64_t used = 0;
  int64_t limit = nomad_syscall3_aux(NOMAD_SYS_TASK_GROUP_QUERY, g, kind, quota, &used);
  if (limit < -1 && limit > -4096) /* -1: no limit */
    fail("quota query (error, quota)", (uint64_t)-limit, quota);
  return used;
}
static uint64_t group_total(nomad_cap_t g) {
  uint64_t sum = 0;
  for (uint64_t q = NOMAD_TG_QUOTA_MEM; q <= NOMAD_TG_QUOTA_LOANS; ++q)
    if (q != NOMAD_TG_QUOTA_CAPS && q != NOMAD_TG_QUOTA_GROUPS)
      sum += usage_of(g, OWN, q);
  return sum;
}

/* Everything the group had is given back, and the group itself goes. */
static void dissolve(worker *w, nomad_cap_t g, const char *what) {
  uint64_t late = now() + HANG_SECONDS / 2 * ticks_per_second;
  AT(w);
  while (group_total(g) != 0 && now() < late)
    nap(w, 300);
  for (uint64_t q = NOMAD_TG_QUOTA_MEM; q <= NOMAD_TG_QUOTA_LOANS; ++q)
    if (q != NOMAD_TG_QUOTA_CAPS && q != NOMAD_TG_QUOTA_GROUPS && usage_of(g, OWN, q) != 0)
      fail(what, q, usage_of(g, OWN, q));
  MUST("group destroy", nomad_task_group_destroy(g, OWN));
}

static void victim_keeper(worker *w) {
  uint64_t window = WINDOW(12 + w->arg);
  brief *b = (brief *)window;
  nomad_cap_t page = (nomad_cap_t)MUST("frame", nomad_mem_alloc(pool, 0));
  MUST("map", nomad_mem_map(page, OWN, self_as, REF, window, RW));
  while (!atomic_load(&stop)) {
    AT(w);
    nomad_cap_t g = (nomad_cap_t)MUST("group", nomad_task_group_create(group, REF));
    nomad_cap_t as = (nomad_cap_t)MUST("space", nomad_as_create(g, OWN));
    if (atomic_load(&stop) && (int64_t)as < 0)
      return;
    memset((void *)b, 0, sizeof *b);
    MUST("code", nomad_mem_map(victim_code, OWN, as, OWN, VICTIM_CODE, RX));
    MUST("brief", nomad_mem_map(page, OWN, as, OWN, VICTIM_BRIEF, RW));
    MUST("stack", nomad_mem_anon(pool, OWN, as, OWN, VICTIM_STACK, 4 * PAGE, RW));
    b->self = (nomad_cap_t)MUST("give", nomad_cap_mint_into(as, OWN, as, OWN, NOMAD_RIGHT_MAP, 0));
    b->pool = (nomad_cap_t)MUST("give", nomad_cap_mint_into(as, OWN, pool, OWN, NOMAD_RIGHT_ALLOC, 0));
    b->parcels = (nomad_cap_t)MUST("give", nomad_cap_mint_into(as, OWN, parcels, OWN, R, 0));
    b->noise = (nomad_cap_t)MUST("give", nomad_cap_mint_into(as, OWN, w->alarm, OWN, NOMAD_RIGHT_SIGNAL, 0));
    nomad_cap_t tcb = (nomad_cap_t)MUST("tcb", nomad_task_create(as, OWN));
    void *entry[4] = {victim_maps, victim_maps, victim_receives, victim_sends};
    nomad_cap_t task[4];
    for (uint64_t i = 0; i < 4; ++i) {
      task[i] = thread(tcb, (void *)in_victim(entry[i]), VICTIM_STACK + (i + 1) * PAGE, VICTIM_BRIEF, i, 120);
      MUST("start", nomad_task_start(task[i], OWN));
    }
    AT(w);
    /* None of them ever leaves by itself. */
    if (usage_of(g, OWN, NOMAD_TG_QUOTA_PROCS) != 1 && !atomic_load(&stop))
      fail("a live process is not on its group's account (usage)", usage_of(g, OWN, NOMAD_TG_QUOTA_PROCS), 1);
    uint64_t until = now() + rnd(w) % (ticks_per_second / 25);
    while (now() < until && !atomic_load(&stop))
      nap(w, 1000);
    if (rnd(w) % 3) {
      MUST("group kill", nomad_task_group_kill(g, OWN));
    } else {
      for (uint64_t i = 0; i < 4; ++i)
        MUST("kill", nomad_task_kill(task[(i + w->arg) % 4], OWN));
    }
    dissolve(w, g, "a killed process still holds (quota, amount)");
    if (atomic_load(&b->error))
      fail("a victim saw something wrong (step, code)", atomic_load(&b->error) >> 32, (uint32_t)atomic_load(&b->error));
    for (uint64_t i = 0; i < 4; ++i)
      nomad_cap_destroy_owned(task[i]);
    nomad_cap_destroy_owned(tcb);
    nomad_cap_destroy_owned(as);
    BEAT(w);
  }
  MUST("unmap", unmap(window, PAGE));
  MUST("free", nomad_cap_destroy_owned(page));
}

/* --- kicks ------------------------------------------------------------------ */

static worker *kicked[2];
static void kick_target(worker *w) {
  while (!atomic_load(&stop)) {
    AT(w);
    uint64_t r = rnd(w), seen;
    if (r % 3 == 0)
      nap(w, (r >> 8) % 3000);
    else if (r % 3 == 1)
      nomad_task_yield();
    else
      for (unsigned i = 0; i < 2000; ++i)
        probe_load(&workers[0].rng, &seen);
    BEAT(w);
  }
}
static void kicker(worker *w) {
  worker *t = kicked[w->arg];
  while (!atomic_load(&stop)) {
    uint64_t n = atomic_fetch_add(&t->kicks_wanted, 1) + 1, late = now() + HANG_SECONDS / 2 * ticks_per_second;
    AT(w);
    MUST("kick", nomad_task_kick(t->task, OWN));
    while (atomic_load(&t->kicks_seen) < n && !atomic_load(&stop)) {
      if (now() > late)
        fail("a kick got lost (wanted, seen)", n, atomic_load(&t->kicks_seen));
      nomad_task_yield();
    }
    BEAT(w);
    dawdle(w);
  }
}

/* --- lent threads -------------------------------------------------------------- */

/* The host registers `entry` for lent threads and idles; a lent thread
 * leaves with its badge for a status, or stays for ever with badge 0. */
IN_VICTIM static void host_main(uint64_t entry, uint64_t stack) {
  SYS6(NOMAD_SYS_IPC_UPCALL_REGISTER, entry, stack, 0, 0, 0, 0);
  for (;;)
    SYS6(NOMAD_SYS_TASK_YIELD, 0, 0, 0, 0, 0, 0);
}
__asm__(".pushsection victim_text, \"ax\", @progbits\n"
        ".balign 16\n"
        "host_entry:\n test %rdi, %rdi\n 1: jz 1b\n mov $15, %eax\n syscall\n jmp .\n"
        ".popsection\n");
extern char host_entry[];

#define LEND_STATUS 77
static _Atomic nomad_cap_t lend_badged, lend_plain;
static word lenders_away, loans_seen;
static worker *lenders[2];
static void lender(worker *w) {
  while (!atomic_load(&stop)) {
    bool stay = rnd(w) % 4 == 0;
    nomad_cap_t host = atomic_load(stay ? &lend_plain : &lend_badged);
    AT(w);
    atomic_fetch_add(&lenders_away, 1);
    int64_t rc = host ? nomad_worker_donate(host, REF) : -1;
    atomic_fetch_sub(&lenders_away, 1);
    /* 0: recalled. An error: the host is gone, or not ready yet. */
    if (rc > 0 && rc != LEND_STATUS)
      fail("a lent thread came back with (status, expected)", (uint64_t)rc, LEND_STATUS);
    BEAT(w);
    dawdle(w);
  }
}
__attribute__((aligned(16), noreturn)) static void lent_for_ever(nomad_cap_t host) {
  while (nomad_worker_donate(host, REF) < 0)
    nomad_task_yield();
  nomad_task_exit(0);
}
static void lend_keeper(worker *w) {
  while (!atomic_load(&stop)) {
    AT(w);
    nomad_cap_t g = (nomad_cap_t)MUST("group", nomad_task_group_create(group, REF));
    nomad_cap_t as = (nomad_cap_t)MUST("space", nomad_as_create(g, OWN));
    if ((int64_t)as < 0)
      return;
    MUST("code", nomad_mem_map(victim_code, OWN, as, OWN, VICTIM_CODE, RX));
    MUST("stack", nomad_mem_anon(pool, OWN, as, OWN, VICTIM_STACK, PAGE, RW));
    nomad_cap_t tcb = (nomad_cap_t)MUST("tcb", nomad_task_create(as, OWN));
    nomad_cap_t host = thread(tcb, (void *)in_victim(host_main), VICTIM_STACK + PAGE, in_victim(host_entry),
                              VICTIM_STACK + PAGE - 8, 120);
    MUST("start", nomad_task_start(host, OWN));
    nomad_cap_t plain = (nomad_cap_t)MUST("mint", nomad_cap_mint(as, OWN, NOMAD_RIGHT_DONATE, 0));
    nomad_cap_t badged = (nomad_cap_t)MUST("mint", nomad_cap_mint(as, OWN, NOMAD_RIGHT_DONATE, LEND_STATUS));
    /* One more thread that never comes back: killed while it is away. */
    nomad_cap_t doomed = thread(self_tcb, lent_for_ever, WINDOW(16) + STACK, plain, 0, 120);
    MUST("start", nomad_task_start(doomed, OWN));
    atomic_store(&lend_plain, plain);
    atomic_store(&lend_badged, badged);
    uint64_t until = now() + rnd(w) % (ticks_per_second / 25);
    while (now() < until && !atomic_load(&stop)) {
      AT(w);
      atomic_fetch_add(&loans_seen, usage_of(g, OWN, NOMAD_TG_QUOTA_LOANS));
      nomad_worker_recall(lenders[rnd(w) % 2]->task, OWN);
      dawdle(w);
    }
    bool host_first = rnd(w) % 2;
    if (host_first)
      MUST("host kill", nomad_task_group_kill(g, OWN));
    MUST("doomed kill", nomad_task_kill(doomed, OWN));
    atomic_store(&lend_plain, 0);
    atomic_store(&lend_badged, 0);
    while (atomic_load(&lenders_away)) {
      AT(w);
      for (int i = 0; i < 2; ++i)
        nomad_worker_recall(lenders[i]->task, OWN);
      nomad_task_yield();
    }
    if (!host_first)
      MUST("host kill", nomad_task_group_kill(g, OWN));
    dissolve(w, g, "a host still holds (quota, amount)");
    nomad_cap_destroy(plain);
    nomad_cap_destroy(badged);
    nomad_cap_destroy_owned(doomed);
    nomad_cap_destroy_owned(host);
    nomad_cap_destroy_owned(tcb);
    nomad_cap_destroy_owned(as);
    BEAT(w);
  }
}

/* --- vector registers -------------------------------------------------------------- */

/* Fills xmm0-xmm15 from `pattern`, then faults on purpose (`how` 1, the
 * handler resumes at fpu_resume) or spins `how` times; stores them. */
extern void fpu_hold(const uint64_t pattern[32], uint64_t out[32], uint64_t how);
extern char fpu_resume[];
#define EACH_XMM(op) op(0) op(1) op(2) op(3) op(4) op(5) op(6) op(7) op(8) op(9) op(10) op(11) op(12) op(13) op(14) op(15)
#define XMM_IN(n) " movups " #n "*16(%rdi), %xmm" #n "\n"
#define XMM_OUT(n) " movups %xmm" #n ", " #n "*16(%rsi)\n"
__asm__(".text\n fpu_hold:\n" EACH_XMM(XMM_IN)
        " cmp $1, %rdx\n jne 1f\n movl $0, 0\n fpu_resume: jmp 2f\n"
        " 1: pause\n dec %rdx\n jnz 1b\n 2:\n" EACH_XMM(XMM_OUT) " ret\n");

static nomad_cap_t fpu_faults;
static worker *fpu_stopper;
static void fpu_check(worker *w, uint64_t how) {
  uint64_t pattern[32], out[32];
  for (int i = 0; i < 32; ++i)
    pattern[i] = rnd(w);
  fpu_hold(pattern, out, how);
  if (memcmp(pattern, out, sizeof out) != 0)
    fail(how == 1 ? "vector registers changed over a fault" : "vector registers changed under a running thread", how, 0);
}
static void fpu_spinner(worker *w) {
  while (!atomic_load(&stop)) {
    AT(w);
    fpu_check(w, 2 + rnd(w) % 20000);
    BEAT(w);
  }
}
/* Stops on a fault and is resumed by fpu_medic. The kernel describes every
 * such stop in its log, so there are only a few a second. */
static void fpu_faulter(worker *w) {
  MUST("no upcall", nomad_thread_upcall_set(NULL, NULL, 0));
  while (!atomic_load(&stop)) {
    AT(w);
    fpu_check(w, 1);
    BEAT(w);
    nap(w, 300000);
  }
  MUST("close", nomad_ipc_channel_close(fpu_faults, OWN));
}
static void fpu_medic(worker *w) {
  for (;;) {
    uint64_t badge;
    AT(w);
    int64_t vector = nomad_ipc_recv(fpu_faults, OWN, &badge);
    if (vector == -NOMAD_E_IPC_CLOSED)
      return;
    if (MUST("fault receive", vector) < 0)
      return;
    nap(w, rnd(w) % 3000); /* others use the registers of that CPU */
    MUST("resume", nomad_task_resume(fpu_stopper->task, OWN, NOMAD_RESUME_SET_RIP, (uint64_t)fpu_resume));
    BEAT(w);
  }
}

static void sleeper(worker *w) {
  while (!atomic_load(&stop)) {
    AT(w);
    uint64_t until = now() + rnd(w) % (ticks_per_second / 300);
    int64_t woke = nomad_sleep_wait_until(w->alarm, OWN, until);
    if ((uint64_t)woke != NOMAD_FUTEX_TIMEOUT_BADGE || now() < until)
      fail("a sleep ended early (badge, too early by)", (uint64_t)woke, until - now());
    BEAT(w);
  }
}

/* --- the rounds --------------------------------------------------------------------- */

static void hire_everybody(void) {
  worker_count = 0;
  remapped[0] = (area){.va = WINDOW(0), .pages = 1};
  remapped[1] = (area){.va = WINDOW(1), .pages = 64};
  moved = (area){.va = WINDOW(2), .pages = 8};
  revoked = (area){.va = WINDOW(5), .pages = 4};
  protected_va = WINDOW(3);
  touch_va = WINDOW(4);
  atomic_store(&protect_phase, 0);
  atomic_store(&touch_done, 0);
  atomic_store(&loans_seen, 0);
  atomic_store(&pump_senders, 2);
  atomic_store(&lend_plain, 0);
  atomic_store(&lend_badged, 0);
  pump = (nomad_cap_t)MUST("channel", nomad_ipc_channel_create(2));
  parcels = (nomad_cap_t)MUST("channel", nomad_ipc_channel_create(4));
  fpu_faults = (nomad_cap_t)MUST("channel", nomad_ipc_channel_create(2));
  for (uint64_t set = 0; set < 2; ++set) {
    hire("remap owner", remap_owner, set);
    for (int i = 0; i < 3; ++i)
      hire("remap user", remap_user, set);
  }
  hire("move owner", move_owner, 0);
  for (int i = 0; i < 2; ++i)
    hire("move user", move_user, 0);
  hire("revoke owner", revoke_owner, 0);
  for (int i = 0; i < 2; ++i)
    hire("revoke user", revoke_user, 0);
  hire("protect owner", protect_owner, 0);
  for (int i = 0; i < 2; ++i)
    hire("protect user", protect_user, 0);
  for (uint64_t i = 0; i < 2; ++i)
    hire("filler", filler, i);
  hire("touch owner", touch_owner, 0);
  for (int i = 0; i < TOUCHERS; ++i)
    hire("toucher", toucher, atomic_load(&touch_epoch));
  for (uint64_t i = 0; i < 2; ++i)
    pumpers[i] = hire("pump sender", pump_sender, i + 1);
  for (uint64_t i = 2; i < 4; ++i)
    pumpers[i] = hire("pump receiver", pump_receiver, i);
  hire("interrupter", pump_interrupter, 0);
  hire("parcel sender", parcel_sender, 0);
  hire("parcel receiver", parcel_receiver, 0);
  for (uint64_t i = 0; i < 2; ++i)
    hire("victim keeper", victim_keeper, i);
  for (uint64_t i = 0; i < 2; ++i) {
    kicked[i] = hire("kick target", kick_target, 0);
    hire("kicker", kicker, i);
  }
  for (int i = 0; i < 2; ++i)
    lenders[i] = hire("lender", lender, 0);
  hire("lend keeper", lend_keeper, 0);
  for (int i = 0; i < 2; ++i)
    hire("fpu spinner", fpu_spinner, 0);
  fpu_stopper = hire("fpu faulter", fpu_faulter, 0);
  MUST("fault bind", nomad_task_fault_bind(fpu_stopper->task, OWN, fpu_faults, OWN, 1));
  hire("fpu medic", fpu_medic, 0);
  hire_priority = 100; /* they interrupt the others wherever those are */
  for (int i = 0; i < 2; ++i)
    hire("sleeper", sleeper, 0);
  hire_priority = 120;
}

static void report(void) {
  uint64_t n = atomic_load(&failures);
  for (uint64_t i = 0; i < n && i < 16; ++i)
    say("FAIL %s: %#llx %#llx", failure[i].what ? failure[i].what : "?",
           (unsigned long long)failure[i].a, (unsigned long long)failure[i].b);
}

/* Counts everybody who has left; notices who stands still. */
static unsigned watch(nomad_cap_t alarm, unsigned left) {
  uint64_t badge;
  nomad_sleep_wait_until(alarm, OWN, now() + ticks_per_second / 20);
  while (nomad_ipc_try_recv(exits, OWN, &badge) >= 0)
    if (badge >= 1 && badge <= worker_count && !workers[badge - 1].exited) {
      workers[badge - 1].exited = true;
      ++left;
    }
  for (unsigned i = 0; i < worker_count; ++i) {
    worker *w = &workers[i];
    uint64_t beats = atomic_load(&w->beats), at_line = atomic_load(&w->at);
    if (w->exited || beats + at_line != w->last_beats || w->last_beat_time == 0) {
      w->last_beats = beats + at_line;
      w->last_beat_time = now();
    } else if (now() - w->last_beat_time > HANG_SECONDS * ticks_per_second) {
      nomad_cap_info_t info = {0};
      nomad_cap_info(w->task, OWN, &info, sizeof info);
      say("%s %u stands still at line %llu, state %#llx, beats %llu", w->name, i,
             (unsigned long long)at_line, (unsigned long long)info.status, (unsigned long long)beats);
      w->last_beat_time = now();
      fail("a thread stands still (index, line)", i, at_line);
    }
  }
  return left;
}

typedef struct {
  uint64_t frames, pool, used[NOMAD_TG_QUOTA_KINDS];
} ledger;

static ledger balance(void) {
  ledger l = {0};
  uint64_t ignored;
  l.frames = (uint64_t)nomad_cpu_stats(NOMAD_STATS_MEMORY, &ignored);
  l.pool = (uint64_t)MUST("pool query", nomad_pool_query(pool, OWN));
  for (uint64_t q = 0; q < NOMAD_TG_QUOTA_KINDS; ++q)
    if (q != NOMAD_TG_QUOTA_PRIO)
      l.used[q] = usage_of(group, REF, q);
  return l;
}

/* Memory that a slow CPU still had to let go of comes back with a later
 * memory syscall; the servers next door need a moment as well. */
static bool settled(nomad_cap_t alarm, const ledger *want, ledger *got) {
  for (int i = 0; i < 400; ++i) {
    if (anon(WINDOW(17), PAGE) == 0)
      unmap(WINDOW(17), PAGE);
    *got = balance();
    if (memcmp(got, want, sizeof *got) == 0)
      return true;
    nomad_sleep_wait_until(alarm, OWN, now() + ticks_per_second / 20);
  }
  return false;
}

static bool play(nomad_cap_t alarm, uint64_t seconds) {
  atomic_store(&stop, 0);
  hire_everybody();
  uint64_t in = atomic_load(&pumped_in), kicks = 0;
  for (unsigned i = 0; i < worker_count; ++i)
    MUST("start", nomad_task_start(workers[i].task, OWN));
  unsigned left = 0;
  uint64_t until = now() + seconds * ticks_per_second;
  while (now() < until && !atomic_load(&failures))
    left = watch(alarm, left);
  atomic_store(&stop, 1);
  uint64_t late = now() + 2 * HANG_SECONDS * ticks_per_second;
  while (left < worker_count && now() < late)
    left = watch(alarm, left);
  if (left < worker_count) {
    for (unsigned i = 0; i < worker_count; ++i)
      if (!workers[i].exited)
        say("%s %u did not leave, line %llu", workers[i].name, i,
               (unsigned long long)atomic_load(&workers[i].at));
    fail("threads did not leave (count)", worker_count - left, 0);
    return false;
  }
  if (atomic_load(&pumped_in) != atomic_load(&pumped_out) ||
      atomic_load(&pumped_in_sum) != atomic_load(&pumped_out_sum))
    fail("messages got lost (sent, received)", atomic_load(&pumped_in), atomic_load(&pumped_out));
  bool sound = atomic_load(&failures) == 0; /* else it was cut short */
  char tally[600];
  int used = 0;
  for (unsigned i = 0; i < worker_count; ++i) {
    const char *name = workers[i].name;
    uint64_t beats = 0;
    bool first = i == 0 || strcmp(name, workers[i - 1].name) != 0;
    for (unsigned j = i; j < worker_count && strcmp(name, workers[j].name) == 0; ++j)
      beats += atomic_load(&workers[j].beats);
    if (first && sound && beats < seconds / 2)
      fail("a scenario stood idle (index, beats)", i, beats);
    if (first)
      used += snprintf(tally + used, sizeof tally - (size_t)used, "%s %llu, ", name, (unsigned long long)beats);
    kicks += atomic_load(&workers[i].kicks_seen);
    MUST("task cap", nomad_cap_destroy_owned(workers[i].task));
  }
  if (sound && atomic_load(&loans_seen) == 0)
    fail("no loan was ever on the host's account", 0, 0);
  say("%sloans seen %llu, messages %llu, kicks %llu", tally, (unsigned long long)atomic_load(&loans_seen), (unsigned long long)(atomic_load(&pumped_in) - in), (unsigned long long)kicks);
  MUST("channel", nomad_cap_revoke(pump));
  MUST("channel", nomad_cap_revoke(parcels));
  MUST("channel", nomad_cap_revoke(fpu_faults));
  return atomic_load(&failures) == 0;
}

extern uint64_t __nomad_tranche;

static bool prepare(void) {
  const uint64_t *tranche = (const uint64_t *)__nomad_tranche;
  nomad_cap_t root_pool = 0;
  for (uint64_t i = 0; i < tranche[1]; ++i) {
    const uint64_t *entry = &tranche[2 + 4 * i];
    if (entry[0] == 1) self_as = entry[1];                /* ROLE_SELF_AS */
    if (entry[0] == 2 && !root_pool) root_pool = entry[1]; /* ROLE_POOL */
    if (entry[0] == 11) group = entry[1];                 /* ROLE_GROUP */
  }
  if (!self_as || !root_pool || !group) {
    say("the boot tranche has no space, pool or group");
    return false;
  }
  ticks_per_second = (uint64_t)nomad_time_freq();
  /* A pool of its own: what is missing at the end is ours. */
  pool = (nomad_cap_t)MUST("pool", nomad_syscall4(NOMAD_SYS_POOL_SPLIT, root_pool, REF, 32768, UINT64_MAX));
  self_tcb = (nomad_cap_t)MUST("tcb", nomad_task_create(self_as, REF));
  exits = (nomad_cap_t)MUST("exits", nomad_ipc_channel_create(64));
  MUST("arena", anon(ARENA, WORKERS * (ALT + STACK)));
  MUST("doomed stack", anon(WINDOW(16), STACK));
  /* The code the other processes run. */
  uint64_t size = (uint64_t)(__stop_victim_text - __start_victim_text), scratch = WINDOW(18);
  victim_code = (nomad_cap_t)MUST("frame", nomad_mem_alloc(pool, 1));
  if (size > 2 * PAGE || atomic_load(&failures))
    return false;
  MUST("map", nomad_mem_map(victim_code, OWN, self_as, REF, scratch, RW));
  memcpy((void *)scratch, __start_victim_text, size);
  MUST("unmap", unmap(scratch, 2 * PAGE));
  return atomic_load(&failures) == 0;
}

int main(void) {
  say("%d rounds of %d s", ROUNDS, SECONDS);
  int64_t alarm = nomad_sleep_handle_create();
  bool ok = prepare() && alarm >= 0;
  ledger first = {0}, last;
  for (int round = 0; ok && round <= ROUNDS; ++round) {
    ok = play((nomad_cap_t)alarm, round == 0 ? WARM_SECONDS : SECONDS);
    if (!ok)
      break;
    if (round == 0) { /* caches are filled, tables have grown */
      nomad_sleep_wait_until((nomad_cap_t)alarm, OWN, now() + ticks_per_second);
      settled((nomad_cap_t)alarm, &first, &last);
      first = last;
    } else if (!settled((nomad_cap_t)alarm, &first, &last)) {
      ok = false;
      say("FAIL not given back: frames %llu -> %llu, pool %llu -> %llu",
             (unsigned long long)first.frames, (unsigned long long)last.frames, (unsigned long long)first.pool,
             (unsigned long long)last.pool);
      for (int q = 0; q < NOMAD_TG_QUOTA_KINDS; ++q)
        if (first.used[q] != last.used[q])
          say("FAIL quota %d: %llu -> %llu", q, (unsigned long long)first.used[q],
                 (unsigned long long)last.used[q]);
    }
    if (ok)
      say("round %d ok on %llu CPUs, frames free %llu, pool %llu, group: memory %llu, processes %llu, threads' loans %llu",
          round, (unsigned long long)nomad_cpu_stats(UINT64_MAX, &(uint64_t){0}), (unsigned long long)last.frames,
          (unsigned long long)last.pool, (unsigned long long)last.used[NOMAD_TG_QUOTA_MEM],
          (unsigned long long)last.used[NOMAD_TG_QUOTA_PROCS], (unsigned long long)last.used[NOMAD_TG_QUOTA_LOANS]);
  }
  report();
  puts(ok ? "SMP-STRESS-OK" : "SMP-STRESS-FAIL");
  return !ok;
}
