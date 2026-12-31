/*
 * posix-smoke: the stand's check of libposix over the thread upcall
 * (PLAN 5.3). A NULL store faults; the kernel enters libposix's upcall,
 * the broker delivers SIGSEGV to the program's handler (on the alt
 * stack), and the handler long-jumps out. The guest also checks
 * asynchronous delivery, lazy memory and stack commits, and SSE
 * across a returning breakpoint handler.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <nomad.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <spawn.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static int pipe_writer(int fd);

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
extern int posix_close(int fd);
static void on_winch(int sig) {
  (void)sig;
  (void)posix_close(-1); /* EBADF, not the interrupted code's business */
  winch = 1;
}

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

extern int posix_errno(void);
extern long posix_getrandom(void *buf, unsigned long count, unsigned flags);
extern uint64_t __nomad_tranche;
extern int posix_pthread_create(const void *attr, uintptr_t (*start)(uintptr_t),
                                uintptr_t arg, uint64_t *thread);
extern int posix_pthread_join(uint64_t thread, uintptr_t *result);
extern int posix_pthread_detach(uint64_t thread);
extern uint64_t posix_pthread_self(void);

extern void posix_upcall_entry(void);
static volatile sig_atomic_t trap_seen;
static volatile unsigned long trap_stack;

static void on_trap(int sig) {
  trap_seen = sig;
  __asm__ volatile("mov %%rsp, %0\n\t"
                   "pxor %%xmm0, %%xmm0"
                   : "=r"(trap_stack) :: "xmm0");
}

static int check_upcall_return(void) {
  const unsigned long len = 16 * 4096;
  unsigned char *alt = mmap(0, len, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (alt == MAP_FAILED) {
    puts("posix-smoke: could not reserve an upcall stack");
    return 1;
  }
  struct sigaction action = {0};
  action.sa_handler = on_trap;
  int failed = 0;
  if (sigaction(SIGTRAP, &action, 0) != 0 ||
      nomad_thread_upcall_set((void *)posix_upcall_entry, alt, len) != 0) {
    puts("posix-smoke: could not arm the trap handler");
    failed = 1;
  } else {
    const unsigned long before[2] = {0x0123456789abcdef, 0xfedcba9876543210};
    unsigned long after[2];
    /* INT3 resumes after the instruction. Until then, no user code has
     * touched the alternate stack, so the kernel must commit the frame. */
    __asm__ volatile("movdqu %1, %%xmm0\n\t"
                     "int3\n\t"
                     "movdqu %%xmm0, %0"
                     : "=m"(after) : "m"(before) : "xmm0", "memory");
    if (trap_seen != SIGTRAP || trap_stack < (unsigned long)alt ||
        trap_stack >= (unsigned long)alt + len) {
      puts("posix-smoke: trap handler missed the reserved stack");
      failed = 1;
    }
    if (after[0] != before[0] || after[1] != before[1]) {
      puts("posix-smoke: upcall return lost XMM0");
      failed = 1;
    }
    if (nomad_thread_upcall_set(0, 0, 0) != 0) {
      puts("posix-smoke: could not disarm the trap handler");
      return 1;
    }
  }
  return (munmap(alt, len) != 0) || failed;
}
/* On a thread of its own: the check ends with no upcall registered, and
 * the main thread needs the runtime's. Without it a signal waits there for
 * a call that sleeps (a child's SIGCHLD came after the wait that reaped it). */
static uintptr_t upcall_return_thread(uintptr_t arg) {
  (void)arg;
  return (uintptr_t)check_upcall_return();
}

/* 2 MiB of stack, far past the eager 256 KiB: the rest commits on touch. */
__attribute__((noinline)) static unsigned long deep(int n) {
  volatile unsigned char pad[4096];
  pad[0] = (unsigned char)n;
  pad[4095] = (unsigned char)(n >> 1);
  /* Keep the entire frame. Clang can scalarize the two volatile byte
   * accesses into adjacent stack slots when the address never escapes. */
  __asm__ volatile("" :: "r"(pad) : "memory");
  if (n == 0) return pad[0] + pad[4095];
  return deep(n - 1) + pad[0];
}

static uintptr_t use_thread_stack(uintptr_t depth) {
  if (!posix_pthread_self())
    return 0;
  __asm__ volatile("int3" ::: "memory");
  return deep((int)depth);
}

static uintptr_t empty_thread(uintptr_t arg) {
  return arg;
}

static int64_t runtime_pool_pages(void) {
  const uint64_t *tranche = (const uint64_t *)__nomad_tranche;
  for (uint64_t i = 0; i < tranche[1]; ++i) {
    const uint64_t *entry = &tranche[2 + 4 * i];
    if (entry[0] == 2 && entry[2] == 0) /* ROLE_POOL, primary grant */
      return nomad_pool_query(entry[1], NOMAD_CAP_REF);
  }
  return -1;
}

/* The real-time priorities (below 96) are for the servers init raises: a
 * program from the disk may not ask for one, at a thread's creation or
 * later (NOMAD_TG_QUOTA_PRIO). The thread here never starts. */
static int check_prio_limit(void) {
  const uint64_t *tranche = (const uint64_t *)__nomad_tranche;
  int64_t tcb = -1;
  for (uint64_t i = 0; i < tranche[1] && tcb < 0; ++i) {
    const uint64_t *entry = &tranche[2 + 4 * i];
    if (entry[0] == 1) /* ROLE_SELF_AS */
      tcb = nomad_task_create(entry[1], NOMAD_CAP_REF);
  }
  if (tcb < 0)
    return 0;
  int ok = 1;
  const uint64_t refused[] = {0, 95};
  for (int i = 0; i < 2; i++)
    ok &= nomad_task_ctx_create(tcb, NOMAD_CAP_OWNED, refused[i]) == -NOMAD_E_TASK_GROUP_QUOTA;
  int64_t thread = nomad_task_ctx_create(tcb, NOMAD_CAP_OWNED, 96);
  ok &= thread >= 0;
  if (thread >= 0) {
    for (int i = 0; i < 2; i++)
      ok &= nomad_task_set_prio(thread, NOMAD_CAP_OWNED, refused[i]) == -NOMAD_E_TASK_GROUP_QUOTA;
    ok &= nomad_task_set_prio(thread, NOMAD_CAP_OWNED, 130) == 0;
    ok &= nomad_task_set_prio(thread, NOMAD_CAP_OWNED, 96) == 0;
    nomad_task_kill(thread, NOMAD_CAP_OWNED);
    nomad_cap_destroy_owned(thread);
  }
  nomad_cap_destroy_owned(tcb);
  return ok;
}

static unsigned int owned_cap_count(uint64_t type) {
  /* The smoke creates fewer than 256 handles of either type. */
  unsigned int count = 0;
  for (uint64_t index = 0; index < 256; ++index) {
    nomad_cap_info_t info;
    if (nomad_cap_info((type << 48) | index, NOMAD_CAP_OWNED,
                       &info, sizeof(info)) == sizeof(info))
      ++count;
  }
  return count;
}

/* errno belongs to the thread: the two refusals overlap. */
static volatile int errno_go, errno_done;
static uintptr_t other_errno(uintptr_t arg) {
  (void)arg;
  while (!errno_go)
    nomad_task_yield();
  const int fresh = posix_errno();
  const int refused = posix_close(-1) == -1 ? posix_errno() : -1;
  errno_done = 1;
  return (uintptr_t)(fresh == 0 ? refused : -2);
}

static void on_trap_errno(int sig) {
  trap_seen = sig;
  (void)posix_close(-1);
}

static int check_errno(void) {
  struct sigaction action = {0};
  uint64_t thread;
  uintptr_t theirs = 0;
  errno_go = errno_done = 0;
  if (posix_pthread_create(0, other_errno, 0, &thread) != 0)
    return 1;
  const int refused = access("/no/such/file", F_OK);
  errno_go = 1;
  while (!errno_done)
    nomad_task_yield();
  const int mine = posix_errno();
  if (posix_pthread_join(thread, &theirs) != 0 || refused != -1 ||
      mine != ENOENT || theirs != EBADF) {
    printf("posix-smoke: errno mine=%d theirs=%d\n", mine, (int)theirs);
    return 1;
  }
  action.sa_handler = on_trap_errno;
  if (sigaction(SIGTRAP, &action, 0) != 0)
    return 1;
  trap_seen = 0;
  (void)access("/no/such/file", F_OK);
  __asm__ volatile("int3" ::: "memory");
  if (trap_seen != SIGTRAP || posix_errno() != ENOENT) {
    printf("posix-smoke: handler errno=%d\n", posix_errno());
    return 1;
  }
  return 0;
}

static int check_thread_stack(void) {
  enum { task_cap = 1, channel_cap = 7 };
  const unsigned int task_caps = owned_cap_count(task_cap);
  const unsigned int channel_caps = owned_cap_count(channel_cap);
  struct sigaction action = {0};
  action.sa_handler = on_trap;
  if (sigaction(SIGTRAP, &action, 0) != 0)
    return 1;
  uint64_t thread;
  uintptr_t result = 0;
  if (posix_pthread_create(0, use_thread_stack, 10, &thread) != 0) {
    printf("posix-smoke: pthread_create e=%d\n", posix_errno());
    return 1;
  }
  if (posix_pthread_join(thread, &result) != 0 || result != 55 ||
      trap_seen != SIGTRAP) {
    printf("posix-smoke: pthread_join e=%d result=%lu\n", posix_errno(),
           (unsigned long)result);
    return 1;
  }
  if (posix_pthread_self() != 0) {
    puts("posix-smoke: main thread TLS identity changed");
    return 1;
  }
  const int64_t baseline = runtime_pool_pages();
  for (unsigned int cycle = 0; cycle < 8; ++cycle) {
    if (posix_pthread_create(0, use_thread_stack, 10, &thread) != 0 ||
        posix_pthread_detach(thread) != 0) {
      printf("posix-smoke: detached thread e=%d\n", posix_errno());
      return 1;
    }
    /* These joins also sweep detached threads whose exit has been
     * delivered. Nothing else tells when that is: wait up to 2 s. */
    for (unsigned int attempt = 0; attempt < 200; ++attempt) {
      if (attempt != 0) {
        const struct timespec tick = {0, 10 * 1000 * 1000};
        nanosleep(&tick, 0);
      }
      if (posix_pthread_create(0, empty_thread, 17, &thread) != 0 ||
          posix_pthread_join(thread, &result) != 0 || result != 17)
        return 1;
      if (runtime_pool_pages() == baseline)
        break;
    }
    const int64_t after = runtime_pool_pages();
    if (baseline < 0 || after != baseline) {
      printf("posix-smoke: thread pool before=%ld after=%ld\n",
             (long)baseline, (long)after);
      return 1;
    }
  }
  if (owned_cap_count(task_cap) != task_caps ||
      owned_cap_count(channel_cap) != channel_caps) {
    puts("posix-smoke: thread capabilities were not released");
    return 1;
  }
  return 0;
}

/* A touch that must fault: SIGSEGV with si_addr, siglongjmp out. */
static int faults_at(volatile unsigned char *p) {
  info_sig = 0;
  info_addr = 1;
  if (sigsetjmp(sjb, 1) == 0) {
    *p = 1;
    return 0;
  }
  return info_sig == SIGSEGV && info_addr == (unsigned long)p;
}

/* O_APPEND writes past one transport page (2026-12-14): APPEND takes a
 * page at most, so the library must split them. 0, or the failed step. */
static int long_append(void) {
  static const char path[] = "/tmp/posix-append.bin";
  static unsigned char out[10000], in[sizeof out];
  for (size_t i = 0; i < sizeof out; i++)
    out[i] = (unsigned char)(i % 251);
  int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (fd < 0)
    return 1;
  /* 4089 bytes: one past APPEND_BUF's payload; then across pages. */
  int bad = write(fd, out, 4089) != 4089 || write(fd, out + 4089, sizeof out - 4089) != (ssize_t)(sizeof out - 4089);
  close(fd);
  if (bad)
    return 2;
  fd = open(path, O_RDONLY);
  if (fd < 0)
    return 3;
  size_t at = 0;
  for (ssize_t n; at < sizeof in && (n = read(fd, in + at, sizeof in - at)) > 0;)
    at += (size_t)n;
  close(fd);
  unlink(path);
  if (at != sizeof in)
    return 4;
  for (size_t i = 0; i < sizeof in; i++)
    if (in[i] != out[i])
      return 5;
  return 0;
}

/* The kinds of open file that are their own objects in libposix: the
 * fixed /dev files and the two ends of a pipe. */
extern int posix_open(const char *path, int flags);
extern long posix_read(int fd, void *buf, unsigned long count);
extern long posix_write(int fd, const void *buf, unsigned long count);
extern int posix_pipe(int fds[2]);
extern int posix_dup2(int fd, int to);
extern int posix_fcntl(int fd, int cmd, int arg);
struct smoke_pollfd { int fd; short events, revents; };
extern int posix_poll(struct smoke_pollfd *fds, unsigned long n, int timeout);

/* The entries of `path`, or -1 when a second walk after rewinddir sees
 * another number of them. */
static int count_twice(const char *path) {
  DIR *dir = opendir(path);
  if (!dir)
    return -1;
  int first = 0, second = 0;
  while (readdir(dir))
    first++;
  rewinddir(dir);
  while (readdir(dir))
    second++;
  closedir(dir);
  return first == second ? first : -1;
}

static int check_file_kinds(void) {
  int bad = 0;
#define CHECK(what) \
  do { \
    if (!(what)) { \
      printf("posix-smoke: line %d errno=%d\n", __LINE__, posix_errno()); \
      bad = 1; \
    } \
  } while (0)
  /* The stand is still sending SIGWINCH: a handler would turn EAGAIN
   * into EINTR. */
  struct sigaction ignore = {0};
  ignore.sa_handler = SIG_IGN;
  CHECK(sigaction(SIGWINCH, &ignore, 0) == 0);
  char buf[8] = "1234567";
  int null = posix_open("/dev/null", O_RDWR);
  int zero = posix_open("/dev/zero", O_RDWR);
  int rnd = posix_open("/dev/urandom", O_RDONLY);
  CHECK(null >= 0 && zero >= 0 && rnd >= 0);
  CHECK(posix_write(null, buf, 8) == 8);
  CHECK(posix_read(null, buf, 8) == 0 && buf[0] == '1');
  CHECK(posix_read(zero, buf, 8) == 8 && buf[0] == 0 && buf[6] == 0);
  long got = posix_read(rnd, buf, 8);
  CHECK(got == 8 || (got < 0 && posix_errno() == EAGAIN));
  CHECK(posix_write(rnd, buf, 1) < 0 && posix_errno() == EBADF);
  posix_close(zero);
  posix_close(rnd);

  /* Files of srv-fs: the shared cursor, the end another descriptor
   * moved, and no reads past it. */
  const char *path = "/tmp/posix-kinds";
  int a = posix_open(path, O_RDWR | O_CREAT | O_TRUNC);
  int log = posix_open(path, O_WRONLY | O_APPEND);
  CHECK(a >= 0 && log >= 0);
  CHECK(posix_write(a, "one", 3) == 3 && posix_write(log, "two", 3) == 3);
  CHECK(lseek(a, 0, SEEK_END) == 6);
  int copy = dup(a);
  CHECK(lseek(copy, 2, SEEK_SET) == 2);
  CHECK(posix_read(a, buf, 8) == 4 && buf[0] == 'e' && buf[1] == 't');
  CHECK(posix_read(copy, buf, 8) == 0);
  posix_close(a);
  CHECK(lseek(copy, 0, SEEK_SET) == 0 && posix_read(copy, buf, 3) == 3 && buf[0] == 'o');
  posix_close(copy);
  posix_close(log);
  CHECK(posix_read(copy, buf, 1) < 0 && posix_errno() == EBADF);
  unlink(path);

  int p[2];
  CHECK(posix_pipe(p) == 0);
  CHECK(posix_fcntl(p[0], F_SETFL, O_NONBLOCK) == 0);
  CHECK(posix_read(p[0], buf, 8) < 0 && posix_errno() == EAGAIN);
  CHECK(posix_write(p[1], "pipe", 4) == 4);
  struct smoke_pollfd row = {p[0], 1 /* POLLIN */, 0};
  CHECK(posix_poll(&row, 1, 0) == 1 && row.revents == 1);
  /* dup2 over the last descriptor closes the write end. */
  CHECK(posix_dup2(null, p[1]) == p[1]);
  CHECK(posix_read(p[0], buf, 8) == 4 && buf[0] == 'p' && buf[3] == 'e');
  CHECK(posix_read(p[0], buf, 8) == 0);
  posix_close(p[0]);
  posix_close(p[1]);
  CHECK(posix_pipe(p) == 0);
  posix_close(p[0]);
  CHECK(posix_write(p[1], "x", 1) < 0 && posix_errno() == EPIPE);
  posix_close(p[1]);
  posix_close(null);

  CHECK(count_twice("/") > 0);
  CHECK(count_twice("/dev") > 5);
  CHECK(count_twice("/proc") == 4);
  int up = posix_open("/proc/uptime", O_RDONLY);
  char text[64];
  got = posix_read(up, text, sizeof text);
  CHECK(got > 3 && text[got - 1] == '\n' && text[0] >= '0' && text[0] <= '9');
  CHECK(posix_read(up, text, sizeof text) >= 0);
  posix_close(up);

  /* Stdin is an open file too; here it has ended (the log console). */
  struct smoke_pollfd in = {0, 1 /* POLLIN */, 0};
  CHECK(!isatty(0));
  CHECK(posix_poll(&in, 1, 0) == 1 && in.revents == 1);
  CHECK(posix_read(0, text, sizeof text) == 0);
  CHECK(posix_fcntl(0, F_SETFL, O_NONBLOCK) == 0);
  CHECK((posix_fcntl(0, F_GETFL, 0) & O_NONBLOCK) != 0);
  if (!bad)
    puts("posix-smoke: file kinds ok");
  return bad;
}

/* A relative name is one file for descriptors and for the C library's
 * streams, wherever chdir went; in a forked child as well. */
static int check_chdir(void) {
  int bad = 0;
  char was[256], text[8] = "";
  FILE *f = NULL;
  int st = -1;
  mkdir("/tmp/posix-cd", 0755);
  CHECK(getcwd(was, sizeof was) && chdir("/tmp/posix-cd") == 0);
  char *own = getcwd(NULL, 0);
  CHECK(own && strcmp(own, "/tmp/posix-cd") == 0);
  free(own);
  int fd = open("here", O_WRONLY | O_CREAT | O_TRUNC, 0644);
  CHECK(fd >= 0 && write(fd, "yes", 3) == 3 && close(fd) == 0);
  CHECK((f = fopen("here", "r")) && fgets(text, sizeof text, f) && strcmp(text, "yes") == 0);
  if (f)
    fclose(f);
  pid_t child = fork();
  if (child == 0)
    _exit((f = fopen("here", "r")) ? 7 : 8);
  CHECK(child > 0 && waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 7);
  int dir = open("..", O_RDONLY | O_DIRECTORY);
  CHECK(dir >= 0 && fchdir(dir) == 0 && close(dir) == 0);
  CHECK((f = fopen("posix-cd/here", "r")) && fclose(f) == 0);
  CHECK(chdir("posix-cd") == 0 && remove("here") == 0 && access("here", F_OK) < 0);
  CHECK(chdir(was) == 0 && rmdir("/tmp/posix-cd") == 0);
  if (!bad)
    puts("posix-smoke: chdir ok");
  return bad;
}

extern unsigned posix_alarm(unsigned seconds);
extern int posix_pipe(int ends[2]);

static volatile int rung;
static void on_alarm(int sig) {
  (void)sig;
  rung++;
}

static long ms_since(const struct timespec *from) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (now.tv_sec - from->tv_sec) * 1000 + (now.tv_nsec - from->tv_nsec) / 1000000;
}

/* Sleeps end when they should, and by a signal. */
static int check_waits(void) {
  int bad = 0;
  struct timespec from, rem = {0, 0};
  struct sigaction sa = {0};
  sa.sa_handler = on_alarm;
  CHECK(sigaction(SIGALRM, &sa, 0) == 0);

  clock_gettime(CLOCK_MONOTONIC, &from);
  const struct timespec nap = {0, 50 * 1000 * 1000}, longer = {1, 200 * 1000 * 1000};
  CHECK(nanosleep(&nap, 0) == 0);
  CHECK(ms_since(&from) >= 50 && ms_since(&from) < 1000);
  clock_gettime(CLOCK_MONOTONIC, &from);
  CHECK(nanosleep(&longer, 0) == 0);
  CHECK(ms_since(&from) >= 1200 && ms_since(&from) < 3000);
  clock_gettime(CLOCK_MONOTONIC, &from);
  CHECK(poll(0, 0, 50) == 0);
  CHECK(ms_since(&from) >= 50 && ms_since(&from) < 1000);

  const struct timespec five = {5, 0};
  posix_alarm(1);
  CHECK(nanosleep(&five, &rem) < 0 && posix_errno() == EINTR && rung == 1);
  CHECK(rem.tv_sec == 3 || (rem.tv_sec == 4 && rem.tv_nsec < 100 * 1000 * 1000));

  int ends[2];
  char c;
  CHECK(posix_pipe(ends) == 0);
  posix_alarm(1);
  CHECK(posix_read(ends[0], &c, 1) < 0 && posix_errno() == EINTR && rung == 2);
  struct pollfd row = {ends[0], POLLIN, 0};
  posix_alarm(1);
  CHECK(poll(&row, 1, -1) < 0 && posix_errno() == EINTR && rung == 3);
  CHECK(poll(&row, 1, 50) == 0);
  CHECK(posix_write(ends[1], "x", 1) == 1 && poll(&row, 1, -1) == 1);
  posix_close(ends[0]);
  posix_close(ends[1]);

  if (!bad)
    puts("posix-smoke: waits ok");
  return bad;
}

/* B.4 4b: a signal is delivered at the call's border, before the call
 * returns (POSIX: kill to self with the signal unblocked, and a
 * sigprocmask that unblocks a pending one). */
static volatile int usr1;
static void on_usr1(int sig) {
  (void)sig;
  usr1++;
}

static int check_border(void) {
  int bad = 0;
  struct sigaction sa = {0};
  sa.sa_handler = on_usr1;
  CHECK(sigaction(SIGUSR1, &sa, 0) == 0);
  CHECK(kill(getpid(), SIGUSR1) == 0 && usr1 == 1);
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR1);
  CHECK(sigprocmask(SIG_BLOCK, &set, 0) == 0);
  CHECK(kill(getpid(), SIGUSR1) == 0 && usr1 == 1);
  CHECK(sigprocmask(SIG_UNBLOCK, &set, 0) == 0 && usr1 == 2);
  if (!bad)
    puts("posix-smoke: border delivery ok");
  return bad;
}

/* ROADMAP B.4 step 5: C threads through pthread.h. Four threads at once
 * take a shared mutex, write into one pipe and open and read files
 * through libposix (the state's lock under contention); once, keys, a
 * recursive mutex and a condition wait. */
#define THREADS 4
#define ROUNDS 200
static pthread_mutex_t counter_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t counter_moved = PTHREAD_COND_INITIALIZER;
static pthread_once_t once_word = PTHREAD_ONCE_INIT;
static pthread_key_t own_key;
static volatile int counter, once_runs, file_errors, key_errors;
static int pipe_ends[2];

static void once_init(void) { once_runs++; }

static void *worker(void *arg) {
  uintptr_t me = (uintptr_t)arg;
  pthread_once(&once_word, once_init);
  if (pthread_setspecific(own_key, (void *)(me + 1)) != 0)
    key_errors++;
  for (int i = 0; i < ROUNDS; i++) {
    pthread_mutex_lock(&counter_lock);
    counter++;
    pthread_cond_signal(&counter_moved);
    pthread_mutex_unlock(&counter_lock);
    char byte = (char)('a' + me);
    if (write(pipe_ends[1], &byte, 1) != 1)
      __atomic_fetch_add(&file_errors, 1, __ATOMIC_RELAXED);
    if (i % 20 == 0) {
      int fd = open("/system/bin/posix-smoke", O_RDONLY);
      char head[4];
      if (fd < 0 || read(fd, head, 4) != 4 || head[1] != 'E' || close(fd) != 0)
        __atomic_fetch_add(&file_errors, 1, __ATOMIC_RELAXED);
    }
  }
  if ((uintptr_t)pthread_getspecific(own_key) != me + 1)
    key_errors++;
  return (void *)(me * 10);
}

static int check_threads(void) {
  int bad = 0;
  pthread_t t[THREADS];
  CHECK(pipe(pipe_ends) == 0);
  CHECK(pthread_key_create(&own_key, 0) == 0);
  for (uintptr_t i = 0; i < THREADS; i++)
    CHECK(pthread_create(&t[i], 0, worker, (void *)i) == 0);
  /* The condition: wait until every round counted. */
  pthread_mutex_lock(&counter_lock);
  while (counter < THREADS * ROUNDS)
    pthread_cond_wait(&counter_moved, &counter_lock);
  pthread_mutex_unlock(&counter_lock);
  for (uintptr_t i = 0; i < THREADS; i++) {
    void *r = 0;
    CHECK(pthread_join(t[i], &r) == 0 && (uintptr_t)r == i * 10);
  }
  char buf[THREADS * ROUNDS];
  size_t got = 0;
  while (got < sizeof(buf)) {
    ssize_t n = read(pipe_ends[0], buf + got, sizeof(buf) - got);
    if (n <= 0)
      break;
    got += (size_t)n;
  }
  int per[THREADS] = {0};
  for (size_t i = 0; i < got; i++)
    if (buf[i] >= 'a' && buf[i] < 'a' + THREADS)
      per[buf[i] - 'a']++;
  CHECK(got == sizeof(buf));
  for (int i = 0; i < THREADS; i++)
    CHECK(per[i] == ROUNDS);
  CHECK(counter == THREADS * ROUNDS && once_runs == 1 && file_errors == 0 && key_errors == 0);
  close(pipe_ends[0]);
  close(pipe_ends[1]);

  pthread_mutexattr_t ma;
  pthread_mutex_t rec;
  CHECK(pthread_mutexattr_init(&ma) == 0 && pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_RECURSIVE) == 0);
  CHECK(pthread_mutex_init(&rec, &ma) == 0);
  CHECK(pthread_mutex_lock(&rec) == 0 && pthread_mutex_lock(&rec) == 0 && pthread_mutex_trylock(&rec) == 0);
  CHECK(pthread_mutex_unlock(&rec) == 0 && pthread_mutex_unlock(&rec) == 0 && pthread_mutex_unlock(&rec) == 0);
  CHECK(pthread_mutex_unlock(&rec) == EPERM);
  pthread_mutex_t ec;
  CHECK(pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_ERRORCHECK) == 0 && pthread_mutex_init(&ec, &ma) == 0);
  CHECK(pthread_mutex_lock(&ec) == 0 && pthread_mutex_lock(&ec) == EDEADLK && pthread_mutex_unlock(&ec) == 0);
  if (!bad)
    puts("posix-smoke: threads ok");
  return bad;
}


/* B.3: a program launches a program. The child is this very image
 * (POSIX_SMOKE_CHILD in its environment): it reads a file through the
 * session it inherited and exits 42; the parent waits for it. */
static int check_child_launch(void) {
  int bad = 0;
  char *argv[] = {"posix-smoke", 0};
  char *envp[] = {"POSIX_SMOKE_CHILD=1", 0};
  pid_t pid = 0;
  CHECK(posix_spawn(&pid, "/system/bin/posix-smoke", 0, 0, argv, envp) == 0);
  if (bad)
    return bad;
  int status = 0;
  CHECK(waitpid((pid_t)pid, &status, 0) == (pid_t)pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  if (!bad)
    printf("posix-smoke: child launch ok (pid %ld)\n", (long)pid);

  /* system() asks /bin/sh, if there is one: it is not libc's own, which
   * knows no shell and says ENOSYS. */
  errno = 0;
  CHECK(system("exit 3") != -1 || errno != ENOSYS);

  /* Process model A: a child a signal ends is WIFSIGNALED, not an
   * exit code. waitid with WNOWAIT reports it and leaves it waitable;
   * waitpid then reaps it; nothing is left. */
  char *envt[] = {"POSIX_SMOKE_CHILD=term", 0};
  CHECK(posix_spawn(&pid, "/system/bin/posix-smoke", 0, 0, argv, envt) == 0);
  if (bad)
    return bad;
  siginfo_t si;
  memset(&si, 0xff, sizeof si);
  CHECK(waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT) == 0);
  CHECK(si.si_signo == SIGCHLD && si.si_code == CLD_KILLED && si.si_pid == (pid_t)pid &&
        si.si_status == SIGTERM);
  status = 0;
  CHECK(waitpid((pid_t)pid, &status, WNOHANG) == (pid_t)pid);
  CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM && !WIFEXITED(status));
  CHECK(waitpid((pid_t)pid, &status, WNOHANG) == -1 && errno == ECHILD);
  CHECK(waitid(P_ALL, 0, &si, 0) == -1 && errno == EINVAL);
  if (!bad)
    puts("posix-smoke: signal death ok");
  return bad;
}

/* Process model B: what a new image inherits, the exec family, PATH,
 * scripts. Each child is this image; its mode says what it checks, its
 * exit code says how it went (60 + the mode's number on success). */
static void on_usr1_exec(int sig) { (void)sig; }

static int image_state_ok(int want_pending) {
  sigset_t now;
  struct sigaction sa;
  if (sigprocmask(SIG_BLOCK, 0, &now) != 0 || !sigismember(&now, SIGUSR2))
    return 0;
  if (sigaction(SIGPIPE, 0, &sa) != 0 || sa.sa_handler != SIG_IGN)
    return 0;
  if (sigaction(SIGUSR1, 0, &sa) != 0 || sa.sa_handler != SIG_DFL)
    return 0;
  sigset_t pend;
  sigemptyset(&pend);
  if (sigpending(&pend) != 0 || (sigismember(&pend, SIGUSR2) == 1) != want_pending)
    return 0;
  return 1;
}

static void on_hup_mark(int sig) {
  (void)sig;
  int fd = open("/tmp/posix-smoke-hup", O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0)
    close(fd);
  _exit(0);
}

/* A thread that makes no calls: it notes the longest gap between its
 * rounds (TSC). The main thread stops the process; once continued, the
 * gap must cover the stop. */
static volatile unsigned long long spin_gap, spin_rounds;
static volatile int spin_on;
static void *spinner(void *arg) {
  (void)arg;
  unsigned long long prev = __builtin_ia32_rdtsc();
  while (spin_on) {
    unsigned long long now = __builtin_ia32_rdtsc();
    if (now - prev > spin_gap)
      spin_gap = now - prev;
    prev = now;
    spin_rounds++;
  }
  return 0;
}
static int spin_through_stop(void) {
  struct timespec tenth = {0, 100000000};
  unsigned long long t0 = __builtin_ia32_rdtsc();
  nanosleep(&tenth, 0);
  unsigned long long per_100ms = __builtin_ia32_rdtsc() - t0;
  pthread_t t;
  spin_on = 1;
  if (pthread_create(&t, 0, spinner, 0) != 0)
    return 0;
  struct timespec ms = {0, 1000000};
  while (spin_rounds < 1000) /* asleep: a tickless CPU would not share */
    nanosleep(&ms, 0);
  spin_gap = 0;
  raise(SIGSTOP); /* the parent holds us 300 ms, then continues */
  nanosleep(&tenth, 0);
  spin_on = 0;
  pthread_join(t, 0);
  return spin_gap > per_100ms * 2; /* a gap over 200 ms: the thread stood */
}

static int lock_probe(void);

static int child_mode(const char *mode, int argc, char **argv) {
  char *envx[] = {"POSIX_SMOKE_CHILD=execd", 0};
  char *argx[] = {"posix-smoke", 0};
  if (strcmp(mode, "spawned") == 0) /* posix_spawn: mask, ignored, nothing pending */
    return image_state_ok(0) ? 61 : 41;
  if (strcmp(mode, "execd") == 0) /* execve: the pending SIGUSR2 too */
    return image_state_ok(1) ? 62 : 42;
  if (strcmp(mode, "exec") == 0) { /* set the state up, then become "execd" */
    kill(getpid(), SIGUSR2); /* blocked: it stays pending across exec */
    execve("/system/bin/posix-smoke", argx, envx);
    return 30 + errno;
  }
  if (strcmp(mode, "execvp") == 0) {
    char *envp[] = {"POSIX_SMOKE_CHILD=pathed", 0};
    setenv("PATH", "/nowhere:/system/bin", 1);
    execvpe("posix-smoke", argx, envp);
    return 30 + errno;
  }
  if (strcmp(mode, "pathed") == 0)
    return 63;
  if (strcmp(mode, "script") == 0) { /* run as the interpreter: argv = me, "arg", script */
    return argc == 3 && strcmp(argv[1], "arg") == 0 && strcmp(argv[2], "/tmp/posix-smoke.sh") == 0 ? 64 : 44;
  }
  if (strcmp(mode, "mallocspin") == 0) { /* signalled inside malloc or free */
    for (;;) {
      char *volatile p = malloc(64);
      if (p)
        *p = 1;
      free(p);
    }
  }
  if (strcmp(mode, "sleep") == 0) { /* a job that waits to be signalled */
    for (;;)
      pause();
  }
  if (strcmp(mode, "hupwatch") == 0) { /* stops itself; a SIGHUP leaves a mark */
    struct sigaction hup = {0};
    hup.sa_handler = on_hup_mark;
    sigaction(SIGHUP, &hup, 0);
    raise(SIGSTOP);
    for (;;)
      pause();
  }
  if (strcmp(mode, "orphaner") == 0) { /* stops a job of its own, then leaves */
    posix_spawnattr_t at;
    posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&at, 0);
    char *env[] = {"POSIX_SMOKE_CHILD=hupwatch", 0};
    pid_t g;
    int st;
    if (posix_spawn(&g, "/system/bin/posix-smoke", 0, &at, argx, env) != 0)
      return 49;
    if (waitpid(g, &st, WUNTRACED) != g || !WIFSTOPPED(st))
      return 50;
    return 69; /* its job's group is orphaned now, with a stopped member */
  }
  if (strcmp(mode, "pipewriter") == 0) /* B.3: 100000 bytes into stdout (a pipe) */
    return pipe_writer(1);
  if (strcmp(mode, "execpipe") == 0) { /* B.3: marks fd 3 CLOEXEC, becomes a pipewriter */
    char *args[] = {"posix-smoke", 0};
    char *envw[] = {"POSIX_SMOKE_CHILD=pipewriter", 0};
    if (fcntl(3, F_SETFD, FD_CLOEXEC) != 0)
      return 53;
    execve("/system/bin/posix-smoke", args, envw);
    return 30 + errno;
  }
  if (strcmp(mode, "pipeforever") == 0) { /* B.3: writes until killed */
    char buf[512];
    memset(buf, 'z', sizeof buf);
    for (;;)
      if (write(1, buf, sizeof buf) <= 0)
        return 54;
  }
  if (strcmp(mode, "execfile") == 0) { /* an open file (no CLOEXEC) at fd 3, then exec */
    char *args[] = {"posix-smoke", 0};
    char *envr[] = {"POSIX_SMOKE_CHILD=readfd3", 0};
    int fd = open("/system/bin/posix-smoke", O_RDONLY);
    if (fd < 0 || (fd != 3 && dup2(fd, 3) != 3))
      return 55;
    execve("/system/bin/posix-smoke", args, envr);
    return 30 + errno;
  }
  if (strcmp(mode, "readfd3") == 0) { /* the file the old image left at fd 3 */
    char head[4];
    ssize_t n = read(3, head, 4);
    if (n != 4) {
      fprintf(stderr, "readfd3 n=%d e=%d\n", (int)n, errno);
      return 56;
    }
    return memcmp(head, "\177ELF", 4) == 0 ? 73 : 57;
  }
  if (strcmp(mode, "readstdin") == 0) { /* an open file as stdin: the ELF word */
    char head[4];
    ssize_t n = read(0, head, 4);
    if (n != 4) {
      fprintf(stderr, "readstdin n=%d e=%d\n", (int)n, errno);
      return 51;
    }
    return memcmp(head, "\177ELF", 4) == 0 ? 72 : 52;
  }
  if (strcmp(mode, "sockecho") == 0) { /* a socket pair end at fd 3: echoes until EOF */
    char buf[1024];
    for (;;) {
      ssize_t n = recv(3, buf, sizeof buf, 0);
      if (n == 0)
        return 74;
      if (n < 0) {
        fprintf(stderr, "sockecho recv e=%d\n", errno);
        return 58;
      }
      for (ssize_t at = 0; at < n;) {
        ssize_t w = send(3, buf + at, (size_t)(n - at), MSG_NOSIGNAL);
        if (w <= 0)
          return 59;
        at += w;
      }
    }
  }
  if (strcmp(mode, "netlisten") == 0) { /* PM v13: a listening TCP socket at fd 3 */
    int e = 0;
    errno = 0;
    if (accept(3, 0, 0) != -1 || errno != EAGAIN)
      e = errno ? errno : -1;
    char b;
    while (read(4, &b, 1) > 0) { /* held until the parent closes the pipe */
    }
    if (e)
      fprintf(stderr, "netlisten accept e=%d\n", e);
    return e ? 62 : 76;
  }
  if (strcmp(mode, "netecho") == 0) { /* PM v13: a connected TCP socket at fd 3 */
    char b[4];
    if (recv(3, b, 4, MSG_WAITALL) != 4) {
      fprintf(stderr, "netecho recv e=%d\n", errno);
      return 64;
    }
    return send(3, b, 4, 0) == 4 ? 79 : 65;
  }
  if (strcmp(mode, "lockkid") == 0) /* FS v12: the parent holds [0, 10) */
    return lock_probe() ? 90 : 66;
  if (strcmp(mode, "execlock") == 0) { /* FS v12: our image before execve locked [0, 10) */
    pid_t g = fork();
    if (g == 0)
      _exit(lock_probe() ? 90 : 66);
    int gst = 0;
    return waitpid(g, &gst, 0) == g && WIFEXITED(gst) && WEXITSTATUS(gst) == 90 ? 94 : 69;
  }
  if (strcmp(mode, "memfdkid") == 0) { /* PM v14: a shared memory object at fd 3 */
    char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, 3, 0);
    if (m == MAP_FAILED) {
      fprintf(stderr, "memfdkid mmap e=%d\n", errno);
      return 67;
    }
    if (memcmp(m, "hello", 5) != 0)
      return 68;
    memcpy(m + 100, "kid", 3);
    return 81;
  }
  if (strcmp(mode, "pipequit") == 0) /* B.3: holds stdin (a pipe) and leaves */
    return 71;
  if (strcmp(mode, "spinstop") == 0) /* a thread spins through a stop */
    return spin_through_stop() ? 68 : 48;
  if (strcmp(mode, "selfstop") == 0) { /* stops itself, ends once continued */
    raise(SIGSTOP);
    return 67;
  }
  if (strcmp(mode, "prio") == 0) /* asks for priorities it may not have */
    return check_prio_limit() ? 72 : 52;
  if (strcmp(mode, "setsid") == 0) /* leaves for a session of its own */
    return setsid() == getpid() && getsid(0) == getpid() && getpgrp() == getpid() ? 65 : 45;
  if (strcmp(mode, "leader") == 0) /* started by POSIX_SPAWN_SETSID */
    return getsid(0) == getpid() && getpgrp() == getpid() && setsid() == -1 && errno == EPERM ? 66 : 46;
  if (strcmp(mode, "fexec") == 0) {
    char *envp[] = {"POSIX_SMOKE_CHILD=pathed", 0};
    int fd = open("/system/bin/posix-smoke", O_RDONLY | O_CLOEXEC);
    fexecve(fd, argx, envp);
    return 30 + errno;
  }
  return 99;
}

static int run_child(const char *mode, const posix_spawnattr_t *attr) {
  char env[64];
  snprintf(env, sizeof env, "POSIX_SMOKE_CHILD=%s", mode);
  char *envp[] = {env, 0};
  char *argv[] = {"posix-smoke", 0};
  pid_t pid;
  int e = posix_spawn(&pid, "/system/bin/posix-smoke", 0, attr, argv, envp);
  if (e != 0)
    return -e;
  int status = 0;
  if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
    return -1000;
  return WEXITSTATUS(status);
}

static int check_launched_prio(void) {
  int bad = 0, r = run_child("prio", 0);
  CHECK(r == 72);
  if (bad == 0)
    puts("posix-smoke: priority limit ok");
  else
    printf("posix-smoke: prio=%d\n", r);
  return bad;
}

static volatile sig_atomic_t group_usr1;
static void on_group_usr1(int sig) {
  (void)sig;
  group_usr1++;
}

/* A signal that finds the program inside malloc or free: its delivery
 * may not need the heap, whose lock the interrupted call holds. */
static int check_signal_in_malloc(void) {
  int bad = 0;
  char *argv[] = {"posix-smoke", 0};
  char *envp[] = {"POSIX_SMOKE_CHILD=mallocspin", 0};
  struct timespec start = {0, 50000000}, step = {0, 10000000};
  for (int i = 0; i < 8 && !bad; i++) {
    pid_t kid, got = 0;
    int st = 0;
    CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, 0, argv, envp) == 0);
    if (bad)
      break;
    nanosleep(&start, 0);
    CHECK(kill(kid, SIGTERM) == 0);
    for (int w = 0; w < 500 && (got = waitpid(kid, &st, WNOHANG)) == 0; w++)
      nanosleep(&step, 0);
    CHECK(got == kid && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);
    if (got == 0) {
      printf("posix-smoke: round %d: stuck in malloc\n", i);
      kill(kid, SIGKILL);
      waitpid(kid, &st, 0);
    }
  }
  if (bad == 0)
    puts("posix-smoke: signal in malloc ok");
  return bad;
}

/* Launch stress, off by default: set to a number of pairs (400 takes a
 * few minutes in QEMU) after a change to launching, sessions or signals.
 * The leaks it found on 2026-12-19 showed only after 35 to 240 pairs. */
#ifndef POSIX_SMOKE_PAIRS
#define POSIX_SMOKE_PAIRS 0
#endif

/* Pairs of children in a group of their own, ended by one killpg, often
 * before their first instruction. */
static int check_launch_pairs(int pairs) {
  int bad = 0;
  char *argv[] = {"posix-smoke", 0};
  char *envp[] = {"POSIX_SMOKE_CHILD=sleep", 0};
  struct timespec step = {0, 5000000};
  posix_spawnattr_t at;
  CHECK(posix_spawnattr_init(&at) == 0);
  CHECK(posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP) == 0);
  int i = 0;
  for (; i < pairs && !bad; i++) {
    pid_t kid[2] = {0, 0};
    for (int j = 0; j < 2 && !bad; j++) {
      posix_spawnattr_setpgroup(&at, kid[0]);
      int e = posix_spawn(&kid[j], "/system/bin/posix-smoke", 0, &at, argv, envp);
      if (e != 0) {
        printf("posix-smoke: pair %d: spawn error %d\n", i, e);
        kid[j] = 0;
        bad = 1;
      }
    }
    if (kid[0] > 0)
      CHECK(killpg(kid[0], SIGTERM) == 0);
    for (int j = 0; j < 2; j++) {
      int st = 0;
      pid_t got = 0;
      if (kid[j] <= 0)
        continue;
      for (int w = 0; w < 600 && (got = waitpid(kid[j], &st, WNOHANG)) == 0; w++)
        nanosleep(&step, 0);
      CHECK(got == kid[j] && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);
      if (got == 0) {
        printf("posix-smoke: pair %d: child %d outlived SIGTERM\n", i, j);
        kill(kid[j], SIGKILL);
        waitpid(kid[j], &st, 0);
      }
    }
    if (i % 50 == 49)
      printf("posix-smoke: %d pairs\n", i + 1);
  }
  posix_spawnattr_destroy(&at);
  printf("posix-smoke: launch pairs %s, %d\n", bad ? "FAILED" : "ok", i);
  return bad;
}

/* Process model C: groups, sessions, group signals and waits. */
static int check_groups(void) {
  int bad = 0, st = 0;
  pid_t me = getpid(), kid, kid2;
  char *argv[] = {"posix-smoke", 0};
  char *sleep_env[] = {"POSIX_SMOKE_CHILD=sleep", 0};
  /* Started by a launcher that is no program: a session of our own. */
  CHECK(getpgrp() == me && getsid(0) == me && getpgid(0) == me);
  errno = 0;
  CHECK(setsid() == -1 && errno == EPERM);
  /* A job in a group of its own; the launcher cannot move it after. */
  posix_spawnattr_t at;
  posix_spawnattr_init(&at);
  CHECK(posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP) == 0);
  posix_spawnattr_setpgroup(&at, 0);
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, &at, argv, sleep_env) == 0);
  CHECK(getpgid(kid) == kid && getsid(kid) == me);
  errno = 0;
  CHECK(setpgid(kid, 0) == -1 && errno == EACCES);
  /* A second job joins the first one's group. */
  posix_spawnattr_setpgroup(&at, kid);
  CHECK(posix_spawn(&kid2, "/system/bin/posix-smoke", 0, &at, argv, sleep_env) == 0);
  CHECK(getpgid(kid2) == kid);
  /* One signal to the group ends both; the group wait names each. */
  CHECK(killpg(kid, SIGTERM) == 0);
  siginfo_t peek = {0};
  CHECK(waitid(P_PGID, kid, &peek, WEXITED | WNOWAIT) == 0 && (peek.si_pid == kid || peek.si_pid == kid2));
  pid_t a = waitpid(peek.si_pid, &st, 0); /* still waitable after the peek */
  CHECK(a == peek.si_pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);
  pid_t b = waitpid(-kid, &st, 0);
  CHECK((b == kid || b == kid2) && b != a && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);
  errno = 0;
  CHECK(waitpid(-kid, &st, WNOHANG) == -1 && errno == ECHILD);
  errno = 0;
  CHECK(kill(-kid, SIGTERM) == -1 && errno == ESRCH);
  /* SIGKILL leaves a child to wait for. */
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, 0, argv, sleep_env) == 0);
  CHECK(getpgid(kid) == me);
  CHECK(kill(kid, SIGKILL) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
  /* waitpid(-1) answers the pid it reaped. */
  char *pathed[] = {"POSIX_SMOKE_CHILD=pathed", 0};
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, 0, argv, pathed) == 0);
  CHECK(waitpid(-1, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 63);
  /* A child leaves for its own session; another is born in one. */
  CHECK(run_child("setsid", 0) == 65);
  CHECK(posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID) == 0);
  CHECK(run_child("leader", &at) == 66);
  /* A group of another session is not ours to join. */
  posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP);
  posix_spawnattr_setpgroup(&at, 1);
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, &at, argv, pathed) == EPERM);
  posix_spawnattr_destroy(&at);
  /* A group holding the caller: the caller has its signal on return. */
  struct sigaction on = {0}, was;
  on.sa_handler = on_group_usr1;
  sigaction(SIGUSR1, &on, &was);
  group_usr1 = 0;
  CHECK(kill(0, SIGUSR1) == 0 && group_usr1 == 1);
  sigaction(SIGUSR1, &was, 0);
  if (bad == 0)
    puts("posix-smoke: groups ok");
  return bad;
}

static volatile sig_atomic_t chld_seen, chld_code, chld_pid, usr2_seen;
static void on_chld_info(int sig, siginfo_t *si, void *uc) {
  (void)sig;
  (void)uc;
  chld_seen++;
  chld_code = si->si_code;
  chld_pid = si->si_pid;
}
static void on_usr2_raise(int sig) {
  (void)sig;
  usr2_seen++;
}

/* Waits (a little) for the SIGCHLD handler to have run. */
static int chld_after(int seen) {
  for (int i = 0; i < 200 && chld_seen == seen; i++) {
    struct timespec t = {0, 5000000};
    nanosleep(&t, 0);
  }
  return chld_seen != seen;
}

/* The same without a call: the signal interrupts plain code, by the
 * kernel's kick alone. */
static int chld_kicks(int seen) {
  for (long i = 0; i < 2000000000L && chld_seen == seen; i++)
    __asm__ volatile("");
  return chld_seen != seen;
}

/* The kernel shares a CPU among equal tasks (2026-12-16): with a
 * spinning thread on every CPU, a thread that sleeps still wakes on
 * time. Before, the timer preempted only for a strictly better
 * priority, and a 100 ms sleep beside a spinner once took 104 s. */
static volatile int share_on;
static volatile unsigned long share_spins[4];
static void *share_spinner(void *arg) {
  uintptr_t me = (uintptr_t)arg;
  while (share_on)
    share_spins[me]++;
  return 0;
}
static int check_fair_share(void) {
  int bad = 0;
  enum { SPINNERS = 4 };
  pthread_t t[SPINNERS];
  share_on = 1;
  for (int i = 0; i < SPINNERS; i++)
    CHECK(pthread_create(&t[i], 0, share_spinner, (void *)(uintptr_t)i) == 0);
  long worst_ms = 0;
  for (int i = 0; i < 5; i++) {
    struct timespec a, b, ten = {0, 10000000};
    clock_gettime(CLOCK_MONOTONIC, &a);
    unsigned long before[SPINNERS];
    for (int k = 0; k < SPINNERS; k++)
      before[k] = share_spins[k];
    nanosleep(&ten, 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long took = (b.tv_sec - a.tv_sec) * 1000L + (b.tv_nsec - a.tv_nsec) / 1000000;
    if (took >= 100) { /* who ran meanwhile: each spinner's rounds */
      printf("posix-smoke: slow sleep %ld ms, spins", took);
      for (int k = 0; k < SPINNERS; k++)
        printf(" %lu", share_spins[k] - before[k]);
      printf("\n");
    }
    long ms = (long)(b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    if (ms > worst_ms)
      worst_ms = ms;
  }
  share_on = 0;
  for (int i = 0; i < SPINNERS; i++)
    pthread_join(t[i], 0);
  CHECK(worst_ms < 500);
  if (bad)
    printf("posix-smoke: fair share worst sleep %ld ms\n", worst_ms);
  else
    printf("posix-smoke: fair share ok (worst 10 ms sleep: %ld ms)\n", worst_ms);
  return bad;
}

/* Twice as many busy threads as CPUs: none waits long, each gets its
 * share (2026-12-22). Before, the program could stand still here. */
static struct crowd {
  _Alignas(64) volatile unsigned long spins;
  volatile unsigned long long longest; /* wait, in TSC ticks */
} crowd[16];
static void *crowd_spinner(void *arg) {
  struct crowd *me = arg;
  unsigned long long last = __builtin_ia32_rdtsc();
  while (share_on) {
    /* The clock now and then: QEMU's RDTSC takes a lock of all CPUs. */
    for (int i = 0; i < 1000; i++)
      me->spins++;
    unsigned long long now = __builtin_ia32_rdtsc();
    if (now - last > me->longest)
      me->longest = now - last;
    last = now;
  }
  return 0;
}
static int check_crowd(void) {
  int bad = 0;
  int n = 2 * (int)sysconf(_SC_NPROCESSORS_ONLN);
  if (n > 16)
    n = 16;
  pthread_t t[16];
  share_on = 1;
  for (int i = 0; i < n; i++)
    CHECK(pthread_create(&t[i], 0, crowd_spinner, &crowd[i]) == 0);
  struct timespec a, b, span = {0, 400000000};
  clock_gettime(CLOCK_MONOTONIC, &a);
  unsigned long long ticks = __builtin_ia32_rdtsc();
  nanosleep(&span, 0);
  clock_gettime(CLOCK_MONOTONIC, &b);
  ticks = __builtin_ia32_rdtsc() - ticks;
  share_on = 0;
  unsigned long long per_ms = ticks / ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000);
  unsigned long least = -1ul, most = 1;
  unsigned long long wait = 0;
  for (int i = 0; i < n; i++) {
    CHECK(pthread_join(t[i], 0) == 0);
    least = crowd[i].spins < least ? crowd[i].spins : least;
    most = crowd[i].spins > most ? crowd[i].spins : most;
    wait = crowd[i].longest > wait ? crowd[i].longest : wait;
  }
  CHECK(wait / per_ms < 200 && least >= most / 5);
  printf("posix-smoke: crowd %s (longest wait %llu ms, least/most %lu%%)\n", bad ? "bad" : "ok", wait / per_ms,
         least * 100 / most);
  return bad;
}

/* B.3: 100000 bytes of a known pattern into `fd`; 70 when all went. */
static int pipe_writer(int fd) {
  char buf[1000];
  for (int i = 0; i < 100; i++) {
    for (int k = 0; k < 1000; k++)
      buf[k] = (char)((i * 1000 + k) % 251);
    for (size_t at = 0; at < sizeof buf;) {
      ssize_t n = write(fd, buf + at, sizeof buf - at);
      if (n <= 0)
        return 50;
      at += (size_t)n;
    }
  }
  return 70;
}

/* Reads `fd` to the end; whether exactly the writer's pattern came. */
static int pipe_reader_ok(int fd, long *got_out) {
  long got = 0;
  int wrong = 0;
  char buf[4096];
  for (;;) {
    ssize_t n = read(fd, buf, sizeof buf);
    if (n <= 0) {
      wrong |= n != 0;
      break;
    }
    for (ssize_t i = 0; i < n; i++)
      wrong |= (unsigned char)buf[i] != (unsigned)((got + i) % 251);
    got += n;
  }
  *got_out = got;
  return !wrong && got == 100000;
}

static long mono_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

/* Spawns posix-smoke in `mode` with `out` as its stdout and `keep` (or
 * -1) as its fd 3; every other pipe end of ours closed in the child. */
static pid_t spawn_onto(const char *mode, int out, int keep, int close_a, int close_b) {
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  /* In order: our other ends go first (one may sit at 1 or 3), then
   * the dups, then the originals. */
  if (close_a >= 0)
    posix_spawn_file_actions_addclose(&fa, close_a);
  if (close_b >= 0)
    posix_spawn_file_actions_addclose(&fa, close_b);
  posix_spawn_file_actions_adddup2(&fa, out, 1);
  if (keep >= 0)
    posix_spawn_file_actions_adddup2(&fa, keep, 3);
  if (out != 1 && out != 3)
    posix_spawn_file_actions_addclose(&fa, out);
  if (keep >= 0 && keep != 3 && keep != 1)
    posix_spawn_file_actions_addclose(&fa, keep);
  char envs[64];
  snprintf(envs, sizeof envs, "POSIX_SMOKE_CHILD=%s", mode);
  char *argv[] = {"posix-smoke", 0};
  char *env[] = {envs, 0};
  pid_t kid = -1;
  if (posix_spawn(&kid, "/system/bin/posix-smoke", &fa, 0, argv, env) != 0)
    kid = -1;
  posix_spawn_file_actions_destroy(&fa);
  return kid;
}

/* B.3 across execve: the image that comes keeps the ends it was handed
 * (stdout); a CLOEXEC end goes with the old image — its reader sees the
 * end at once, while the new image still writes. Two writers on one
 * pipe both get through in time (each wait binds the channel again).
 * A writer killed in the middle: the reader gets the end. */
static int check_pipe_lives(void) {
  int bad = 0, st = 0, p[2], q[2];
  CHECK(pipe(p) == 0 && pipe(q) == 0);
  pid_t kid = spawn_onto("execpipe", p[1], q[1], p[0], q[0]);
  CHECK(kid > 0);
  close(p[1]);
  close(q[1]);
  char c;
  long t0 = mono_ms();
  CHECK(read(q[0], &c, 1) == 0); /* the CLOEXEC end went with exec */
  long got = 0;
  errno = 0;
  int exec_ok = pipe_reader_ok(p[0], &got);
  if (!exec_ok)
    printf("posix-smoke: exec pipe got=%ld errno=%d\n", got, errno);
  CHECK(exec_ok);
  long ms_exec = mono_ms() - t0;
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 70);
  close(p[0]);
  close(q[0]);

  CHECK(pipe(p) == 0);
  pid_t w1 = spawn_onto("pipewriter", p[1], -1, p[0], -1);
  pid_t w2 = spawn_onto("pipewriter", p[1], -1, p[0], -1);
  CHECK(w1 > 0 && w2 > 0);
  close(p[1]);
  t0 = mono_ms();
  long both = 0;
  char buf[4096];
  for (ssize_t n; (n = read(p[0], buf, sizeof buf)) > 0;)
    both += n;
  long ms_two = mono_ms() - t0;
  CHECK(both == 200000);
  CHECK(waitpid(w1, &st, 0) == w1 && WIFEXITED(st) && WEXITSTATUS(st) == 70);
  CHECK(waitpid(w2, &st, 0) == w2 && WIFEXITED(st) && WEXITSTATUS(st) == 70);
  close(p[0]);

  CHECK(pipe(p) == 0);
  kid = spawn_onto("pipeforever", p[1], -1, p[0], -1);
  CHECK(kid > 0);
  close(p[1]);
  long seen = 0;
  while (seen < 50000) {
    ssize_t n = read(p[0], buf, sizeof buf);
    if (n <= 0)
      break;
    seen += n;
  }
  CHECK(seen >= 50000);
  CHECK(kill(kid, SIGKILL) == 0);
  ssize_t n;
  while ((n = read(p[0], buf, sizeof buf)) > 0)
    ;
  CHECK(n == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
  close(p[0]);
  printf("posix-smoke: pipe lives %s (exec %ld ms, two writers %ld ms)\n", bad ? "FAILED" : "ok", ms_exec, ms_two);
  return bad;
}

/* An open regular file across execve (`cmd < file` in a shell is
 * fork, open, dup2, execve). */
static int check_exec_file(void) {
  int bad = 0;
  int got = run_child("execfile", 0);
  if (got != 73) {
    printf("posix-smoke: exec file got=%d\n", got);
    bad++;
  } else
    puts("posix-smoke: exec file ok");
  return bad;
}

/* An open regular file handed to a spawned child (its stdin). */
static int check_spawn_file(void) {
  int bad = 0, st = 0;
  int fd = open("/system/bin/posix-smoke", O_RDONLY);
  CHECK(fd >= 0);
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, fd, 0);
  char *argv[] = {"posix-smoke", 0};
  char *env[] = {"POSIX_SMOKE_CHILD=readstdin", 0};
  pid_t kid;
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", &fa, 0, argv, env) == 0);
  posix_spawn_file_actions_destroy(&fa);
  CHECK(waitpid(kid, &st, 0) == kid);
  close(fd);
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 72) {
    printf("posix-smoke: spawn file st=%d\n", st);
    bad++;
  } else if (!bad)
    puts("posix-smoke: spawn file ok");
  return bad;
}

/* B.3 after fork: the forked child writes while we read — the child
 * maps the page and binds its channels anew. The ring holds 28 KiB, so
 * both sides wait several times; a missing wake costs the 1 s glance
 * each time, hence the time bound. */
static int check_fork_pipe(void) {
  int bad = 0, st = 0, p[2];
  CHECK(pipe(p) == 0);
  long t0 = mono_ms();
  pid_t kid = fork();
  if (kid == 0) {
    close(p[0]);
    _exit(pipe_writer(p[1]));
  }
  CHECK(kid > 0);
  close(p[1]);
  long got = 0;
  CHECK(pipe_reader_ok(p[0], &got));
  long ms = mono_ms() - t0;
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 70);
  CHECK(ms < 3000);
  close(p[0]);
  if (bad)
    printf("posix-smoke: fork pipe got=%ld ms=%ld st=%d\n", got, ms, st);
  else
    puts("posix-smoke: fork pipe ok");
  return bad;
}

/* socketpair(AF_UNIX, SOCK_STREAM): in the process, across posix_spawn
 * (an echoing child at fd 3, more bytes each way than a write holds,
 * shutdown gives it EOF, its exit gives us EPIPE) and across fork. */
static int check_socketpair(void) {
  int bad = 0, st = 0, sv[2];
  char buf[64];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  CHECK(send(sv[0], "ping", 4, 0) == 4 && recv(sv[1], buf, sizeof buf, 0) == 4 && memcmp(buf, "ping", 4) == 0);
  errno = 0;
  CHECK(recv(sv[0], buf, sizeof buf, MSG_DONTWAIT) == -1 && errno == EAGAIN);
  struct iovec iov[2] = {{"ab", 2}, {"cde", 3}};
  CHECK(writev(sv[1], iov, 2) == 5 && recv(sv[0], buf, 5, MSG_WAITALL) == 5 && memcmp(buf, "abcde", 5) == 0);
  char ctl[64] = {0};
  struct msghdr mh = {0};
  mh.msg_iov = iov;
  mh.msg_iovlen = 1;
  mh.msg_control = ctl;
  mh.msg_controllen = sizeof ctl;
  errno = 0;
  CHECK(sendmsg(sv[0], &mh, 0) == -1 && errno == EOPNOTSUPP);
  struct stat sst;
  CHECK(fstat(sv[0], &sst) == 0 && S_ISSOCK(sst.st_mode));
  errno = 0;
  CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv + 0) == -1 && errno == EPROTONOSUPPORT);
  close(sv[0]);
  close(sv[1]);
  if (bad) {
    printf("posix-smoke: socketpair local bad=%d\n", bad);
    return bad;
  }

  /* Across posix_spawn: the child echoes fd 3. */
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  /* sv[0] may be fd 3 itself: close it first, then move sv[1] there. */
  posix_spawn_file_actions_addclose(&fa, sv[0]);
  posix_spawn_file_actions_adddup2(&fa, sv[1], 3);
  char *argv[] = {"posix-smoke", 0};
  char *echo[] = {"POSIX_SMOKE_CHILD=sockecho", 0};
  pid_t kid = -1;
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", &fa, 0, argv, echo) == 0);
  posix_spawn_file_actions_destroy(&fa);
  close(sv[1]);
  static char out[20000], back[20000];
  for (size_t i = 0; i < sizeof out; i++)
    out[i] = (char)('a' + i % 26);
  size_t sent = 0;
  while (sent < sizeof out) {
    ssize_t w = send(sv[0], out + sent, sizeof out - sent, MSG_NOSIGNAL);
    if (w <= 0)
      break;
    sent += (size_t)w;
  }
  CHECK(sent == sizeof out);
  CHECK(shutdown(sv[0], SHUT_WR) == 0);
  ssize_t got = recv(sv[0], back, sizeof back, MSG_WAITALL);
  CHECK(got == (ssize_t)sizeof back && memcmp(out, back, sizeof back) == 0);
  CHECK(recv(sv[0], buf, sizeof buf, 0) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 74);
  struct sigaction ign = {0}, old;
  ign.sa_handler = SIG_IGN;
  sigaction(SIGPIPE, &ign, &old);
  CHECK(shutdown(sv[0], SHUT_RD) == 0); /* a no-op on the shut side's peer */
  close(sv[0]);
  if (bad) {
    printf("posix-smoke: socketpair spawn sent=%zu got=%zd st=%d\n", sent, got, st);
    sigaction(SIGPIPE, &old, 0);
    return bad;
  }

  /* Across fork, and EPIPE once the peer is gone. */
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  kid = fork();
  if (kid == 0) {
    char b[8];
    close(sv[0]);
    if (recv(sv[1], b, 4, MSG_WAITALL) != 4 || memcmp(b, "fork", 4) != 0)
      _exit(60);
    _exit(send(sv[1], "back", 4, 0) == 4 ? 75 : 61);
  }
  CHECK(kid > 0);
  close(sv[1]);
  CHECK(send(sv[0], "fork", 4, 0) == 4);
  CHECK(recv(sv[0], buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "back", 4) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 75);
  CHECK(recv(sv[0], buf, sizeof buf, 0) == 0);
  ssize_t w = -2;
  errno = 0;
  for (int i = 0; i < 100 && w != -1; i++) { /* the manager's count lands after the reap */
    w = send(sv[0], "x", 1, MSG_NOSIGNAL);
    if (w != -1) {
      struct timespec t = {0, 10000000};
      nanosleep(&t, 0);
    }
  }
  CHECK(w == -1 && errno == EPIPE);
  close(sv[0]);
  sigaction(SIGPIPE, &old, 0);
  if (bad)
    printf("posix-smoke: socketpair fork st=%d w=%zd e=%d\n", st, w, errno);
  else
    puts("posix-smoke: socketpair ok");
  return bad;
}

/* PM v14: shared memory — anonymous shared memory stays shared across
 * fork; a memfd reads, writes, grows, is mapped by a spawned child, a
 * private mapping is a copy, and a mapping outlives close(fd) and the
 * parent's own unmapping. */
/* FS v12 record locks. The parent holds an exclusive lock on bytes
 * [0, 10) of LOCK_PATH; another process (a fork child, a spawned one)
 * must be refused there, see the parent as the holder, and lock past
 * it freely. */
#define LOCK_PATH "/tmp/posix-lock"
static struct flock lock_span(short type, off_t start, off_t len) {
  struct flock l;
  memset(&l, 0, sizeof l);
  l.l_type = type;
  l.l_whence = SEEK_SET;
  l.l_start = start;
  l.l_len = len;
  return l;
}

static int lock_probe(void) {
  int fd = open(LOCK_PATH, O_RDWR);
  if (fd < 0)
    return 0;
  struct flock l = lock_span(F_WRLCK, 5, 1);
  int refused = fcntl(fd, F_SETLK, &l) < 0 && (errno == EAGAIN || errno == EACCES);
  l = lock_span(F_RDLCK, 0, 10);
  int seen = fcntl(fd, F_GETLK, &l) == 0 && l.l_type == F_WRLCK && l.l_start == 0 &&
             l.l_len == 10 && l.l_pid == getppid();
  struct flock got = l;
  l = lock_span(F_WRLCK, 20, 10);
  int past = fcntl(fd, F_SETLK, &l) == 0;
  if (!(refused && seen && past))
    fprintf(stderr, "lock_probe refused=%d seen=%d (type %d start %ld len %ld pid %d/%d) past=%d\n", refused, seen,
            got.l_type, (long)got.l_start, (long)got.l_len, (int)got.l_pid, (int)getppid(), past);
  close(fd);
  return refused && seen && past;
}

static int check_locks(void) {
  int bad = 0, st = 0;
  int fd = open(LOCK_PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
  CHECK(fd >= 0);
  if (fd < 0)
    return bad;
  char buf[100];
  memset(buf, 'L', sizeof buf);
  CHECK(write(fd, buf, sizeof buf) == (ssize_t)sizeof buf);
  struct flock l = lock_span(F_WRLCK, 0, 10);
  CHECK(fcntl(fd, F_SETLK, &l) == 0);
  /* Our own lock never refuses us; GETLK sees nothing in the way. */
  l = lock_span(F_WRLCK, 0, 0);
  CHECK(fcntl(fd, F_GETLK, &l) == 0 && l.l_type == F_UNLCK);

  /* A fork child is another owner: no locks inherited. */
  pid_t kid = fork();
  if (kid == 0)
    _exit(lock_probe() ? 90 : 66);
  CHECK(kid > 0 && waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 90);

  /* A spawned program: the same. */
  char *argv[] = {"posix-smoke", 0};
  char *env[] = {"POSIX_SMOKE_CHILD=lockkid", 0};
  kid = -1;
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, 0, argv, env) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 90);

  /* lockf: from the cursor on. */
  CHECK(lseek(fd, 50, SEEK_SET) == 50 && lockf(fd, F_TLOCK, 10) == 0 && lockf(fd, F_TEST, 10) == 0);

  /* The waiting form: the child waits until a close of a dup of ours
   * drops the lock (POSIX: any close of the file releases). */
  int dup_fd = dup(fd);
  CHECK(dup_fd >= 0);
  kid = fork();
  if (kid == 0) {
    int cfd = open(LOCK_PATH, O_RDWR);
    struct flock w = lock_span(F_WRLCK, 0, 10);
    if (cfd < 0 || fcntl(cfd, F_SETLKW, &w) != 0)
      _exit(67);
    _exit(92);
  }
  struct timespec nap = {0, 100 * 1000 * 1000};
  nanosleep(&nap, 0);
  CHECK(waitpid(kid, &st, WNOHANG) == 0); /* still waiting */
  CHECK(close(dup_fd) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 92);

  /* A child that dies holding a lock leaves it free. */
  kid = fork();
  if (kid == 0) {
    int cfd = open(LOCK_PATH, O_RDWR);
    struct flock h = lock_span(F_WRLCK, 70, 10);
    _exit(cfd >= 0 && fcntl(cfd, F_SETLK, &h) == 0 ? 93 : 68);
  }
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 93);
  l = lock_span(F_WRLCK, 70, 10);
  CHECK(fcntl(fd, F_SETLK, &l) == 0);
  /* An execve keeps the process's locks (a grandchild of the new image
   * still meets them, held by the same pid). */
  kid = fork();
  if (kid == 0) {
    int cfd = open(LOCK_PATH, O_RDWR);
    struct flock h = lock_span(F_WRLCK, 0, 10);
    if (cfd < 0 || fcntl(cfd, F_SETLK, &h) != 0)
      _exit(70);
    char *xargv[] = {"posix-smoke", 0};
    char *xenv[] = {"POSIX_SMOKE_CHILD=execlock", 0};
    execve("/system/bin/posix-smoke", xargv, xenv);
    _exit(71);
  }
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 94);
  /* A shared lock wants a readable descriptor. */
  int wo = open(LOCK_PATH, O_WRONLY);
  l = lock_span(F_RDLCK, 0, 1);
  CHECK(wo >= 0 && fcntl(wo, F_SETLK, &l) < 0 && errno == EBADF);
  close(wo);
  close(fd);
  unlink(LOCK_PATH);
  if (!bad)
    printf("posix-smoke: locks ok\n");
  return bad;
}

static int check_memfd(void) {
  int bad = 0, st = 0;
  volatile char *a = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(a != MAP_FAILED);
  if (bad)
    return bad;
  a[0] = 1;
  pid_t kid = fork();
  if (kid == 0) {
    a[0] = 42;
    _exit(80);
  }
  CHECK(kid > 0 && waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 80);
  CHECK(a[0] == 42);
  CHECK(munmap((void *)a, 4096) == 0);
  if (bad) {
    printf("posix-smoke: memfd fork shared a=%d st=%d\n", a[0], st);
    return bad;
  }

  int fd = memfd_create("smoke", MFD_CLOEXEC);
  CHECK(fd >= 0);
  if (bad)
    return bad;
  char buf[16];
  CHECK(ftruncate(fd, 8192) == 0 && fsync(fd) == 0);
  CHECK(write(fd, "hello", 5) == 5);
  CHECK(lseek(fd, 0, SEEK_SET) == 0 && read(fd, buf, 5) == 5 && memcmp(buf, "hello", 5) == 0);
  struct stat sb;
  CHECK(fstat(fd, &sb) == 0 && sb.st_size == 8192);
  char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(m != MAP_FAILED);
  if (bad)
    return bad;
  CHECK(memcmp(m, "hello", 5) == 0 && m[6000] == 0);
  m[4096] = 'Z';
  CHECK(lseek(fd, 4096, SEEK_SET) == 4096 && read(fd, buf, 1) == 1 && buf[0] == 'Z');

  /* A spawned child maps it (fd 3) and writes. */
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, fd, 3);
  char *argv[] = {"posix-smoke", 0};
  char *env[] = {"POSIX_SMOKE_CHILD=memfdkid", 0};
  kid = -1;
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", &fa, 0, argv, env) == 0);
  posix_spawn_file_actions_destroy(&fa);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 81);
  CHECK(memcmp(m + 100, "kid", 3) == 0);

  /* Grown while mapped; the larger size maps. */
  CHECK(ftruncate(fd, 3 * 4096) == 0);
  char *m3 = mmap(0, 3 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(m3 != MAP_FAILED);
  if (m3 != MAP_FAILED) {
    CHECK(m3[8192 + 50] == 0 && memcmp(m3 + 100, "kid", 3) == 0);
    m3[8192] = 'G';
    CHECK(lseek(fd, 8192, SEEK_SET) == 8192 && read(fd, buf, 1) == 1 && buf[0] == 'G');
    CHECK(munmap(m3, 3 * 4096) == 0);
  }

  /* Shrink then grow: the bytes past the shrink read zero again. */
  CHECK(lseek(fd, 9000, SEEK_SET) == 9000 && write(fd, "A", 1) == 1);
  CHECK(ftruncate(fd, 8192) == 0 && ftruncate(fd, 3 * 4096) == 0);
  CHECK(lseek(fd, 9000, SEEK_SET) == 9000 && read(fd, buf, 1) == 1 && buf[0] == 0);
  /* A mapping longer than the object: the tail is reserved, unmapping
   * all of it works. */
  char *big = mmap(0, 8 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(big != MAP_FAILED);
  if (big != MAP_FAILED) {
    CHECK(memcmp(big + 100, "kid", 3) == 0);
    CHECK(munmap(big, 8 * 4096) == 0);
  }

  /* A private mapping is a copy. */
  char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  CHECK(p != MAP_FAILED);
  if (p != MAP_FAILED) {
    CHECK(memcmp(p, "hello", 5) == 0);
    p[0] = 'X';
    CHECK(m[0] == 'h');
    CHECK(munmap(p, 4096) == 0);
  }

  /* The mapping outlives the descriptor, and a fork child's copy of it
   * outlives the parent's. */
  CHECK(close(fd) == 0);
  m[1] = 'E';
  kid = fork();
  if (kid == 0) {
    struct timespec w = {0, 100000000};
    nanosleep(&w, 0);
    _exit(m[1] == 'E' && m[4096] == 'Z' ? 82 : 69);
  }
  CHECK(kid > 0);
  CHECK(munmap(m, 8192) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 82);
  if (bad)
    printf("posix-smoke: memfd st=%d\n", st);
  else
    puts("posix-smoke: memfd ok");
  return bad;
}

/* A listening TCP socket on `port`, non-blocking; -1 — refused. */
static int tcp_door(int port) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0)
    return -1;
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET;
  a.sin_port = htons((unsigned short)port);
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 4) != 0) {
    int e = errno;
    close(s);
    errno = e;
    return -1;
  }
  fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
  return s;
}

/* PM v13: a srv-net socket handed to a child (posix_spawn) is held by
 * both: the child still has it once the parent closes its copy (the
 * port stays taken), and it closes when the child is gone. Across fork
 * the child holds it too, and its exit leaves the parent's. */
static int check_net_socket(void) {
  int bad = 0, st = 0, p[2];
  int s = tcp_door(5555);
  if (s < 0 && errno == EIO) { /* no net plane on this stand */
    puts("posix-smoke: net socket skipped");
    return 0;
  }
  CHECK(s >= 0);
  CHECK(pipe(p) == 0);
  if (bad)
    return bad;
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  /* The door at 3, the pipe's read end at 4 (each may sit on the other's
   * number: move them out of the way first). */
  int s9 = dup2(s, 9), p8 = dup2(p[0], 8);
  close(s);
  close(p[0]);
  posix_spawn_file_actions_adddup2(&fa, s9, 3);
  posix_spawn_file_actions_adddup2(&fa, p8, 4);
  posix_spawn_file_actions_addclose(&fa, p[1]);
  char *argv[] = {"posix-smoke", 0};
  char *env[] = {"POSIX_SMOKE_CHILD=netlisten", 0};
  pid_t kid = -1;
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", &fa, 0, argv, env) == 0);
  posix_spawn_file_actions_destroy(&fa);
  close(s9);
  close(p8);
  /* Our copy is gone; the child's holds the port. */
  errno = 0;
  int t = tcp_door(5555);
  int busy = errno;
  CHECK(t == -1 && busy == EADDRINUSE);
  close(p[1]);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 76);
  /* The child is gone: the manager lets its holding go, the port frees. */
  for (int i = 0; i < 100 && (t = tcp_door(5555)) < 0; i++) {
    struct timespec w = {0, 10000000};
    nanosleep(&w, 0);
  }
  CHECK(t >= 0);
  if (bad) {
    printf("posix-smoke: net socket spawn busy=%d st=%d t=%d\n", busy, st, t);
    return bad;
  }

  /* Data over a handed-on connection: dial our own door (the guest's
   * address on profile a), then a spawned child and a forked one each
   * wait for bytes on the accepted end and answer. */
  int c = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in me = {0};
  me.sin_family = AF_INET;
  me.sin_port = htons(5555);
  me.sin_addr.s_addr = htonl(0x0A000001);
  fcntl(c, F_SETFL, fcntl(c, F_GETFL) | O_NONBLOCK);
  int cr = connect(c, (struct sockaddr *)&me, sizeof me);
  int a = -1;
  for (int i = 0; i < 300 && a < 0; i++) {
    a = accept(t, 0, 0);
    if (a < 0) {
      struct timespec w = {0, 10000000};
      nanosleep(&w, 0);
    }
  }
  if (a < 0) {
    printf("posix-smoke: net socket self-dial unreachable (connect=%d e=%d), data not checked\n", cr, errno);
    close(c);
  } else {
    fcntl(c, F_SETFL, fcntl(c, F_GETFL) & ~O_NONBLOCK);
    fcntl(a, F_SETFL, fcntl(a, F_GETFL) & ~O_NONBLOCK);
    char got[4];
    /* posix_spawn: the accepted end at 3. */
    int a9 = dup2(a, 9);
    close(a);
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, a9, 3);
    char *echo[] = {"POSIX_SMOKE_CHILD=netecho", 0};
    CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", &fa, 0, argv, echo) == 0);
    posix_spawn_file_actions_destroy(&fa);
    CHECK(send(c, "ping", 4, 0) == 4 && recv(c, got, 4, MSG_WAITALL) == 4 && memcmp(got, "ping", 4) == 0);
    CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 79);
    /* fork: the child blocks in recv until we write. */
    kid = fork();
    if (kid == 0) {
      char b[4];
      _exit(recv(a9, b, 4, MSG_WAITALL) == 4 && send(a9, "pong", 4, 0) == 4 ? 78 : 66);
    }
    CHECK(kid > 0);
    struct timespec w = {0, 200000000};
    nanosleep(&w, 0);
    CHECK(send(c, "wake", 4, 0) == 4 && recv(c, got, 4, MSG_WAITALL) == 4 && memcmp(got, "pong", 4) == 0);
    CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 78);
    close(a9);
    close(c);
    if (bad) {
      printf("posix-smoke: net socket data st=%d\n", st);
      return bad;
    }
    puts("posix-smoke: net socket data ok");
  }

  /* Across fork: the child accepts on it; the parent's stays. */
  kid = fork();
  if (kid == 0) {
    errno = 0;
    _exit(accept(t, 0, 0) == -1 && errno == EAGAIN ? 77 : 63);
  }
  CHECK(kid > 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 77);
  errno = 0;
  CHECK(accept(t, 0, 0) == -1 && errno == EAGAIN);
  close(t);
  if (bad)
    printf("posix-smoke: net socket fork st=%d\n", st);
  else
    puts("posix-smoke: net socket ok");
  return bad;
}

/* B.3: a pipe between processes — the child's stdout into our read
 * end, more bytes than the ring holds (both sides wait and wake), the
 * end of the data once the child is gone; a write with no reader left
 * is EPIPE. */
static int check_cross_pipe(void) {
  int bad = 0, st = 0, p[2];
  char *argv[] = {"posix-smoke", 0};
  CHECK(pipe(p) == 0);
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  posix_spawn_file_actions_addclose(&fa, p[0]);
  char *writer[] = {"POSIX_SMOKE_CHILD=pipewriter", 0};
  pid_t kid;
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", &fa, 0, argv, writer) == 0);
  posix_spawn_file_actions_destroy(&fa);
  close(p[1]);
  long got = 0, t0 = mono_ms();
  CHECK(pipe_reader_ok(p[0], &got));
  long ms = mono_ms() - t0;
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 70);
  CHECK(ms < 5000); /* the child's own start counts here */
  close(p[0]);
  if (bad)
    printf("posix-smoke: cross pipe got=%ld ms=%ld st=%d\n", got, ms, st);
  /* The reader leaves: EPIPE. */
  CHECK(pipe(p) == 0);
  struct sigaction ign = {0}, old;
  ign.sa_handler = SIG_IGN;
  sigaction(SIGPIPE, &ign, &old);
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[0], 0);
  posix_spawn_file_actions_addclose(&fa, p[1]);
  char *quit[] = {"POSIX_SMOKE_CHILD=pipequit", 0};
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", &fa, 0, argv, quit) == 0);
  posix_spawn_file_actions_destroy(&fa);
  close(p[0]);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 71);
  errno = 0;
  ssize_t w = -2;
  for (int i = 0; i < 100 && w != -1; i++) { /* the manager's count lands after the reap */
    w = write(p[1], "x", 1);
    if (w != -1) {
      struct timespec t = {0, 10000000};
      nanosleep(&t, 0);
    }
  }
  CHECK(w == -1 && errno == EPIPE);
  close(p[1]);
  sigaction(SIGPIPE, &old, 0);
  if (bad == 0)
    puts("posix-smoke: cross pipe ok");
  return bad;
}

/* ROADMAP B.4 4г: the environment under its lock — threads setting,
 * reading and removing their own names lose nothing. */
static void *env_worker(void *arg) {
  long id = (long)arg, bad = 0;
  char name[32], value[32];
  for (int i = 0; i < 200; i++) {
    snprintf(name, sizeof name, "SMOKE_T%ld_%d", id, i % 8);
    snprintf(value, sizeof value, "%ld.%d", id, i);
    if (setenv(name, value, 1) != 0)
      bad++;
    const char *got = getenv(name);
    if (!got || strcmp(got, value) != 0)
      bad++;
    if (i % 3 == 0 && (unsetenv(name) != 0 || getenv(name)))
      bad++;
  }
  return (void *)bad;
}
static int check_env_threads(void) {
  int bad = 0;
  pthread_t t[4];
  for (long i = 0; i < 4; i++)
    CHECK(pthread_create(&t[i], 0, env_worker, (void *)i) == 0);
  for (int i = 0; i < 4; i++) {
    void *r = (void *)1;
    CHECK(pthread_join(t[i], &r) == 0 && r == 0);
  }
  CHECK(setenv("SMOKE_KEEP", "a", 1) == 0 && setenv("SMOKE_KEEP", "b", 0) == 0);
  CHECK(strcmp(getenv("SMOKE_KEEP"), "a") == 0);
  if (bad == 0)
    puts("posix-smoke: env threads ok");
  return bad;
}

/* Process model Г: stop and continue, the launcher's view of them,
 * SIGCHLD when it happens, raise through sigaction. */
static int check_jobs(void) {
  int bad = 0, st = 0, seen;
  pid_t kid;
  char *argv[] = {"posix-smoke", 0};
  char *sleep_env[] = {"POSIX_SMOKE_CHILD=sleep", 0};
  /* raise and signal() go through sigaction. */
  struct sigaction on = {0}, was_usr2, was_chld;
  on.sa_handler = on_usr2_raise;
  sigaction(SIGUSR2, &on, &was_usr2);
  usr2_seen = 0;
  CHECK(raise(SIGUSR2) == 0 && usr2_seen == 1);
  CHECK(signal(SIGUSR2, SIG_IGN) == on_usr2_raise);
  CHECK(raise(SIGUSR2) == 0 && usr2_seen == 1);
  struct sigaction now;
  CHECK(sigaction(SIGUSR2, 0, &now) == 0 && now.sa_handler == SIG_IGN);
  sigaction(SIGUSR2, &was_usr2, 0);
  /* SIGCHLD with what happened, before any wait. */
  struct sigaction info = {0};
  info.sa_sigaction = on_chld_info;
  info.sa_flags = SA_SIGINFO | SA_RESTART; /* else a wait is EINTR, as POSIX says */
  sigaction(SIGCHLD, &info, &was_chld);
  /* A job of its own: our group is orphaned (our launcher is no
   * process of the session), the job's is not — we link it. */
  posix_spawnattr_t job;
  posix_spawnattr_init(&job);
  posix_spawnattr_setflags(&job, POSIX_SPAWN_SETPGROUP);
  posix_spawnattr_setpgroup(&job, 0);
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, &job, argv, sleep_env) == 0);
  seen = chld_seen;
  CHECK(kill(kid, SIGSTOP) == 0);
  CHECK(waitpid(kid, &st, WUNTRACED) == kid && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
  CHECK(chld_after(seen) && chld_code == CLD_STOPPED && chld_pid == kid);
  CHECK(waitpid(kid, &st, WUNTRACED | WNOHANG) == 0); /* reported once */
  seen = chld_seen;
  CHECK(kill(kid, SIGCONT) == 0);
  CHECK(waitpid(kid, &st, WCONTINUED) == kid && WIFCONTINUED(st));
  CHECK(chld_after(seen) && chld_code == CLD_CONTINUED && chld_pid == kid);
  /* The terminal's stop stops it too; SIGKILL ends it stopped. */
  CHECK(kill(kid, SIGTSTP) == 0);
  siginfo_t wi = {0};
  CHECK(waitid(P_PID, kid, &wi, WSTOPPED | WNOWAIT) == 0 && wi.si_code == CLD_STOPPED);
  CHECK(waitid(P_PID, kid, &wi, WSTOPPED) == 0 && wi.si_code == CLD_STOPPED && wi.si_status == SIGTSTP);
  seen = chld_seen;
  CHECK(kill(kid, SIGKILL) == 0);
  CHECK(chld_kicks(seen) && chld_code == CLD_KILLED && chld_pid == kid);
  posix_spawnattr_destroy(&job);
  CHECK(waitpid(kid, &st, 0) == kid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
  /* A child that stops itself and ends once continued. */
  char *selfstop[] = {"POSIX_SMOKE_CHILD=selfstop", 0};
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, 0, argv, selfstop) == 0);
  CHECK(waitpid(kid, &st, WUNTRACED) == kid && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
  seen = chld_seen;
  CHECK(kill(kid, SIGCONT) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 67);
  CHECK(chld_seen != seen);
  sigaction(SIGCHLD, &was_chld, 0);
  /* Every thread stops: one that makes no calls stands too. */
  char *spin[] = {"POSIX_SMOKE_CHILD=spinstop", 0};
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, 0, argv, spin) == 0);
  CHECK(waitpid(kid, &st, WUNTRACED) == kid && WIFSTOPPED(st));
  struct timespec hold = {0, 300000000};
  nanosleep(&hold, 0);
  CHECK(kill(kid, SIGCONT) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 68);
  /* An orphaned group with a stopped member: SIGHUP, then SIGCONT. */
  unlink("/tmp/posix-smoke-hup");
  char *orph[] = {"POSIX_SMOKE_CHILD=orphaner", 0};
  CHECK(posix_spawn(&kid, "/system/bin/posix-smoke", 0, 0, argv, orph) == 0);
  CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 69);
  struct stat hs;
  int marked = 0;
  for (int i = 0; i < 200 && !marked; i++) {
    struct timespec t = {0, 10000000};
    nanosleep(&t, 0);
    marked = stat("/tmp/posix-smoke-hup", &hs) == 0;
  }
  CHECK(marked);
  if (bad == 0)
    puts("posix-smoke: jobs ok");
  return bad;
}

static int check_exec(void) {
  int bad = 0, r;
  struct sigaction ign = {0}, catch = {0};
  ign.sa_handler = SIG_IGN;
  catch.sa_handler = on_usr1_exec;
  struct sigaction old_pipe, old_usr1;
  sigset_t block, old_mask;
  sigemptyset(&block);
  sigaddset(&block, SIGUSR2);
  CHECK(sigaction(SIGPIPE, &ign, &old_pipe) == 0 && sigaction(SIGUSR1, &catch, &old_usr1) == 0);
  CHECK(sigprocmask(SIG_BLOCK, &block, &old_mask) == 0);

  /* posix_spawn keeps the mask and the ignored, resets the caught. */
  CHECK((r = run_child("spawned", 0)) == 61);
  if (bad) printf("posix-smoke: spawned=%d\n", r);
  /* execve keeps the pending one as well. */
  CHECK((r = run_child("exec", 0)) == 62);
  if (bad) printf("posix-smoke: exec=%d\n", r);
  /* The attributes: SETSIGMASK empties the mask, SETSIGDEF un-ignores. */
  posix_spawnattr_t attr;
  sigset_t none, pipe_only;
  sigemptyset(&none);
  sigemptyset(&pipe_only);
  sigaddset(&pipe_only, SIGPIPE);
  posix_spawnattr_init(&attr);
  CHECK(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF) == 0);
  posix_spawnattr_setsigmask(&attr, &none);
  posix_spawnattr_setsigdefault(&attr, &pipe_only);
  CHECK((r = run_child("spawned", &attr)) == 41); /* the child sees the difference */
  CHECK(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER) == EINVAL);
  posix_spawnattr_destroy(&attr);
  /* PATH search, fexecve. */
  CHECK((r = run_child("execvp", 0)) == 63);
  if (bad) printf("posix-smoke: execvp=%d\n", r);
  CHECK((r = run_child("fexec", 0)) == 63);
  if (bad) printf("posix-smoke: fexec=%d\n", r);
  /* addopen's mode: the file the parent creates for the child. */
  {
    posix_spawn_file_actions_t fa;
    char *envp[] = {"POSIX_SMOKE_CHILD=pathed", 0};
    char *argv[] = {"posix-smoke", 0};
    pid_t pid;
    int status = 0;
    struct stat st;
    unlink("/tmp/posix-smoke-mode");
    mode_t old = umask(022);
    posix_spawn_file_actions_init(&fa);
    CHECK(posix_spawn_file_actions_addopen(&fa, 5, "/tmp/posix-smoke-mode", O_WRONLY | O_CREAT, 0640) == 0);
    CHECK(posix_spawn(&pid, "/system/bin/posix-smoke", &fa, 0, argv, envp) == 0);
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 63);
    CHECK(stat("/tmp/posix-smoke-mode", &st) == 0 && (st.st_mode & 0777) == 0640);
    if (bad) printf("posix-smoke: mode=%o\n", (unsigned)(st.st_mode & 0777));
    posix_spawn_file_actions_destroy(&fa);
    umask(old);
  }
  /* A script runs its interpreter with the script as an argument. */
  int fd = open("/tmp/posix-smoke.sh", O_WRONLY | O_CREAT | O_TRUNC, 0755);
  static const char line[] = "#!/system/bin/posix-smoke arg\n";
  CHECK(fd >= 0 && write(fd, line, sizeof line - 1) == (ssize_t)(sizeof line - 1) && close(fd) == 0);
  {
    char *envp[] = {"POSIX_SMOKE_CHILD=script", 0};
    char *argv[] = {"posix-smoke.sh", 0};
    pid_t pid;
    int status = 0;
    CHECK(posix_spawn(&pid, "/tmp/posix-smoke.sh", 0, 0, argv, envp) == 0);
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 64);
    if (bad) printf("posix-smoke: script=%d\n", WEXITSTATUS(status));
  }
  /* Neither a program nor a script: ENOEXEC, the caller keeps running. */
  fd = open("/tmp/posix-smoke.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
  CHECK(fd >= 0 && write(fd, "text\n", 5) == 5 && close(fd) == 0);
  {
    char *argv[] = {"x", 0};
    CHECK(execv("/tmp/posix-smoke.txt", argv) == -1 && errno == ENOEXEC);
    int tfd = open("/tmp/posix-smoke.txt", O_RDONLY);
    CHECK(tfd >= 0 && fexecve(tfd, argv, environ) == -1 && errno == ENOEXEC);
    close(tfd);
    CHECK(fexecve(tfd, argv, environ) == -1 && errno == EBADF);
    CHECK(execl("/nowhere/x", "x", (char *)0) == -1 && errno == ENOENT);
    CHECK(execlp("no-such-program", "x", (char *)0) == -1 && errno == ENOENT);
  }
  sigprocmask(SIG_SETMASK, &old_mask, 0);
  sigaction(SIGPIPE, &old_pipe, 0);
  sigaction(SIGUSR1, &old_usr1, 0);
  if (!bad)
    puts("posix-smoke: exec family ok");
  return bad;
}

static int fork_trace;
static void fork_prepare_first(void) { fork_trace = fork_trace * 10 + 1; }
static void fork_prepare_second(void) { fork_trace = fork_trace * 10 + 2; }
static void fork_parent_first(void) { fork_trace = fork_trace * 10 + 3; }
static void fork_parent_second(void) { fork_trace = fork_trace * 10 + 4; }
static void fork_child_first(void) { fork_trace = fork_trace * 10 + 5; }
static void fork_child_second(void) { fork_trace = fork_trace * 10 + 6; }

static int check_fork(void) {
  int bad = 0;
  int fd = open("/system/bin/posix-smoke", O_RDONLY | O_CLOEXEC);
  CHECK(fd >= 0);
  int *heap = malloc(sizeof(*heap));
  CHECK(heap != NULL);
  int p[2] = {-1, -1};
  CHECK(pipe(p) == 0);
  if (bad) goto cleanup;
  CHECK(lseek(fd, 5, SEEK_SET) == 5);
  CHECK(pthread_atfork(fork_prepare_first, fork_parent_first, fork_child_first) == 0);
  CHECK(pthread_atfork(fork_prepare_second, fork_parent_second, fork_child_second) == 0);
  volatile int stack = 17;
  *heap = 23;
  pid_t parent = getpid();
  pid_t child = fork();
  if (child == 0) {
    if (getpid() == parent || getppid() != parent || fork_trace != 2156 || stack != 17 || *heap != 23 ||
        fcntl(fd, F_GETFD) != FD_CLOEXEC || lseek(fd, 0, SEEK_CUR) != 5)
      _exit(91);
    char byte;
    if (read(fd, &byte, 1) != 1 || fcntl(fd, F_SETFL, O_NONBLOCK) != 0 || close(fd) != 0)
      _exit(92);
    if (close(p[0]) != 0 || write(p[1], "f", 1) != 1 || close(p[1]) != 0)
      _exit(93);
    *heap = 5;
    stack = 7;
    _exit(37);
  }
  CHECK(child > 0);
  if (child < 0) goto cleanup;
  CHECK(close(p[1]) == 0);
  p[1] = -1;
  int status = 0;
  CHECK(waitpid(child, &status, 0) == child);
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 37)
    printf("posix-smoke: fork child status=%d\n", status);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 37);
  CHECK(fork_trace == 2134 && stack == 17 && *heap == 23);
  CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
  CHECK(fcntl(fd, F_GETFL) == (O_RDONLY | O_NONBLOCK));
  CHECK(lseek(fd, 0, SEEK_CUR) == 6);
  char byte = 0;
  CHECK(read(p[0], &byte, 1) == 1 && byte == 'f');
  CHECK(read(p[0], &byte, 1) == 0);
  CHECK(close(p[0]) == 0);
  p[0] = -1;

  child = fork();
  if (child == 0) {
    setenv("POSIX_SMOKE_CHILD", "1", 1);
    execl("/system/bin/posix-smoke", "posix-smoke", (char *)0);
    _exit(94);
  }
  CHECK(child > 0);
  if (child > 0) {
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
  }

cleanup:
  if (p[0] >= 0) close(p[0]);
  if (p[1] >= 0) close(p[1]);
  if (fd >= 0) close(fd);
  free(heap);
  if (!bad) puts("posix-smoke: fork ok");
  return bad;
}

#undef CHECK

int main(int argc, char **argv) {
  if (getenv("POSIX_SMOKE_CHILD") && strcmp(getenv("POSIX_SMOKE_CHILD"), "term") != 0 &&
      strcmp(getenv("POSIX_SMOKE_CHILD"), "1") != 0)
    return child_mode(getenv("POSIX_SMOKE_CHILD"), argc, argv);
  if (getenv("POSIX_SMOKE_CHILD")) {
    if (strcmp(getenv("POSIX_SMOKE_CHILD"), "term") == 0) {
      kill(getpid(), SIGTERM); /* the default action ends it here */
      return 44;
    }
    struct stat st;
    return stat("/system/bin/posix-smoke", &st) == 0 && S_ISREG(st.st_mode) ? 42 : 43;
  }
  int failures = check_fork();
  {
    /* Pseudo-terminals: pty-smoke plays both ends (its own marker). */
    char *pargv[] = {"pty-smoke", NULL};
    char *penv[] = {"TERM=linux", NULL};
    pid_t p = -1;
    int st = 0;
    pid_t got = -1;
    if (posix_spawn(&p, "/system/bin/pty-smoke", 0, 0, pargv, penv) == 0)
      while ((got = waitpid(p, &st, 0)) < 0 && errno == EINTR) {
      }
    if (got != p || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
      printf("posix-smoke: pty-smoke status %#x\n", st);
      failures++;
    } else {
      puts("posix-smoke: pty ok");
    }
  }
  int append_step = long_append();
  if (append_step != 0) {
    printf("posix-smoke: long append step %d e=%d\n", append_step, errno);
    failures++;
  } else {
    puts("posix-smoke: long append ok");
  }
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
  (void)access("/no/such/file", F_OK);
  time_t t0 = time(NULL);
  while (!winch && time(NULL) - t0 < 10) {
    __asm__ volatile("" ::: "memory"); /* a pure compute loop: no libposix call */
  }
  if (!winch) {
    puts("posix-smoke: no asynchronous SIGWINCH within 10 s");
    failures++;
  } else if (posix_errno() != ENOENT) {
    printf("posix-smoke: async handler errno=%d\n", posix_errno());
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
  /* PLAN 5.4: 512 MiB MAP_NORESERVE from a purse of at most 64 MiB —
   * only touched pages are drawn. */
  unsigned long big = 512ul << 20;
  unsigned char *r = mmap(0, big, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (r == MAP_FAILED) {
    printf("posix-smoke: noreserve e=%d\n", errno);
    failures++;
  } else {
    r[0] = 7;
    r[big / 2 + 123] = 8;
    r[big - 1] = 9;
    if (r[0] != 7 || r[big / 2 + 123] != 8 || r[big - 1] != 9 || r[4096] != 0) {
      puts("posix-smoke: reserve pages lost their bytes");
      failures++;
    }
    /* The kernel's own copy into an untouched reserve page (RANDOM):
     * committed before the copy, not EFAULT. */
    long got = posix_getrandom(r + (3ul << 20) + 100, 64, 0);
    if (got != 64 && !(got < 0 && posix_errno() == 11)) {
      printf("posix-smoke: rnd e=%d\n", posix_errno());
      failures++;
    } else if (got < 0) {
      puts("posix-smoke: rnd unseeded, skip");
    }
    if (!faults_at(r - 1)) {
      puts("posix-smoke: the page below the reserve did not fault");
      failures++;
    }
    if (munmap(r + (1ul << 20), 1ul << 20) != 0 || !faults_at(r + (1ul << 20) + 5)) {
      puts("posix-smoke: an unreserved piece did not fault");
      failures++;
    }
    if (r[0] != 7) {
      puts("posix-smoke: the reserve's other end was lost");
      failures++;
    }
    munmap(r, big);
  }
  int64_t stack_pages_before = runtime_pool_pages();
  unsigned long d = deep(512);
  int64_t stack_pages_after = runtime_pool_pages();
  if (d == 0) {
    puts("posix-smoke: deep recursion");
    failures++;
  }
  if (stack_pages_after < 0 || stack_pages_before < stack_pages_after + 256) {
    printf("posix-smoke: runtime pool before=%ld after=%ld\n",
           (long)stack_pages_before, (long)stack_pages_after);
    failures++;
  }
  puts("posix-smoke: reserve part done");
  failures += check_errno();
  failures += check_file_kinds();
  failures += check_chdir();
  failures += check_waits();
  failures += check_border();
  failures += check_threads();
  failures += check_child_launch();
  failures += check_launched_prio();
  failures += check_socketpair();
  failures += check_net_socket();
  failures += check_memfd();
  failures += check_locks();
  failures += check_exec();
  failures += check_signal_in_malloc();
  if (POSIX_SMOKE_PAIRS > 0)
    failures += check_launch_pairs(POSIX_SMOKE_PAIRS);
  failures += check_groups();
  failures += check_thread_stack();
  uint64_t trapper;
  uintptr_t trapped = 1;
  if (posix_pthread_create(0, upcall_return_thread, 0, &trapper) != 0 ||
      posix_pthread_join(trapper, &trapped) != 0 || trapped != 0) {
    puts("posix-smoke: upcall return failed");
    failures++;
  }
  failures += check_cross_pipe();
  failures += check_fork_pipe();
  failures += check_pipe_lives();
  failures += check_spawn_file();
  failures += check_exec_file();
  failures += check_env_threads();
  failures += check_fair_share();
  failures += check_crowd();
  /* Last: its orphaned grandchild gives memory back to our pool late,
   * which the pool checks above would see. */
  failures += check_jobs();
  puts(failures == 0 ? "POSIX-SMOKE-OK" : "POSIX-SMOKE-FAIL");
  return failures;
}
