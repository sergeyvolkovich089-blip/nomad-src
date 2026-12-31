/* libposix's POSIX names for C programs: bare-named wrappers over the
 * posix_* exports (lib/libposix/src/real.rs). Each moves libposix's errno
 * into the C errno on failure. What nomad does not have answers ENOSYS
 * (exec, popen) rather than pretending. */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <nomad.h>
#include <pthread.h>
#include <sched.h>
#include <pty.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

int posix_errno(void);
void *posix_mmap(uintptr_t addr, size_t len, int prot, int flags, int fd, size_t offset);
int posix_munmap(uintptr_t addr, size_t len);
int posix_memfd_create(unsigned int flags);
int posix_pty_open(int flags);
int posix_pty_ctl(int fd, int op);
int posix_pty_name(int fd, char *buf, size_t len);
int posix_mprotect(uintptr_t addr, size_t len, int prot);
int posix_msync(uintptr_t addr, size_t len, int flags);
int posix_open(const char *path, int flags);
int posix_open_mode(const char *path, int flags, unsigned mode);
int posix_close(int fd);
long posix_read(int fd, void *buf, size_t n);
long posix_write(int fd, const void *buf, size_t n);
long posix_lseek(int fd, long off, int whence);
int posix_ftruncate(int fd, off_t size);
int posix_fsync(int fd);
int posix_dup(int fd);
int posix_dup2(int fd, int to);
int posix_unlink(const char *path);
int posix_rmdir(const char *path);
int posix_mkdir(const char *path);
int posix_mkdir_mode(const char *path, unsigned mode);
int posix_chdir(const char *path);
int posix_chmod(const char *path, unsigned mode);
int posix_fchmod(int fd, unsigned mode);
int posix_fchmodat(const char *path, unsigned mode, int flag);
int posix_utimensat(const char *path, const struct timespec *times, int flag);
int posix_futimens(int fd, const struct timespec *times);
int posix_symlink(const char *target, const char *path);
char *posix_realpath(const char *path, char *buf, size_t size);
int posix_getentropy(void *buf, size_t len);
unsigned posix_umask(unsigned mask);
int posix_stat(const char *path, struct stat *st);
int posix_lstat(const char *path, struct stat *st);
int posix_fstat(int fd, struct stat *st);
char *posix_getcwd(char *buf, size_t size);
int posix_isatty(int fd);
long posix_getpid(void);
int64_t posix_fork(void);
int64_t posix_getppid(void);
int posix_kill(long pid, int sig);
int posix_fcntl(int fd, int cmd, int arg);
int posix_fcntl_lock(int fd, int cmd, struct flock *fl);
int posix_ioctl(int fd, long req, void *arg);
long posix_fpathconf(int fd, int name);
long posix_pathconf(const char *path, int name);
int posix_tcgetattr(int fd, struct termios *t);
int posix_tcsetattr(int fd, int how, const struct termios *t);
long posix_tcgetpgrp(int fd, int session);
int posix_tcsetpgrp(int fd, long group);
int posix_clock_gettime(int clock, struct timespec *ts);
int posix_clock_getres(int clock, struct timespec *ts);
int posix_nanosleep(const struct timespec *req, struct timespec *rem);
long posix_sysconf(int name);
int posix_pipe(int fds[2]);
const char *__nomad_getprogname(void);
struct posix_sigaction {
    unsigned long handler;
    unsigned mask;
    int flags;
};
int posix_sigaction(int sig, const struct posix_sigaction *act, struct posix_sigaction *old);
int posix_sigprocmask(int how, const unsigned *set, unsigned *old);
unsigned posix_sigmask_save(void);
void posix_sigmask_restore(unsigned bits);
int posix_uname(void *out);
long posix_waitpid(long pid, int *status, int flags);
long posix_readlink(const char *path, char *buf, size_t size);
long posix_getdents(int fd, void *buf, size_t size);
int posix_link(const char *old, const char *new_path);
int posix_mount(const char *source, const char *target, const char *fstype, unsigned long flags, const void *data);
int posix_umount(const char *target);

static int fail(void) {
    errno = posix_errno();
    return -1;
}
#define CHECK(expr)                                                                                                    \
    do {                                                                                                               \
        long r_ = (long)(expr);                                                                                        \
        return r_ < 0 ? fail() : r_;                                                                                   \
    } while (0)

/* --- The standard streams' seam (libc's std streams call these) ------- */

long __nomad_stdio_write(int fd, const void *data, size_t size, int *err) {
    size_t done = 0;
    while (done < size) {
        long n = posix_write(fd, (const char *)data + done, size - done);
        if (n < 0) {
            *err = posix_errno();
            return done ? (long)done : -1;
        }
        done += (size_t)n;
    }
    return (long)done;
}

/* Blocking, as a stream read is: the terminal answers EAGAIN while
 * nothing is pending, so wait a tick and ask again. */
long __nomad_stdio_read(int fd, void *buf, size_t size, int *err) {
    for (;;) {
        long n = posix_read(fd, buf, size);
        if (n >= 0)
            return n;
        int e = posix_errno();
        if (e != EAGAIN) {
            *err = e;
            return -1;
        }
        struct timespec ts = {0, 10 * 1000 * 1000};
        posix_nanosleep(&ts, nullptr);
    }
}

/* --- <stdio.h> bridges -------------------------------------------------- */

FILE *__nomad_stdio_fdopen(int fd, const char *mode, int *err);
int __nomad_stdio_fileno(FILE *f);

long __nomad_stdio_seek(int fd, long offset, int whence, int *err) {
    long at = posix_lseek(fd, offset, whence);
    if (at < 0)
        *err = posix_errno();
    return at;
}
int __nomad_stdio_close(int fd) { return posix_close(fd) < 0 ? posix_errno() : 0; }

int fileno(FILE *f) {
    int fd = __nomad_stdio_fileno(f);
    if (fd < 0)
        errno = EBADF;
    return fd;
}

FILE *fdopen(int fd, const char *mode) {
    int err = 0;
    FILE *f = __nomad_stdio_fdopen(fd, mode, &err);
    if (!f)
        errno = err;
    return f;
}

static_assert(sizeof(off_t) == sizeof(long));
int fseeko(FILE *stream, off_t offset, int whence) {
    return fseek(stream, (long)offset, whence);
}
off_t ftello(FILE *stream) { return (off_t)ftell(stream); }


/* --- <stdlib.h>, <strings.h> ------------------------------------------ */

/* The environment: the birth blob's array until the first change, then a
 * heap copy of it. Replaced words are not freed (getenv's answers and
 * putenv's words may still be in use). The array changes under a lock
 * that llvm-libc's getenv takes too (ROADMAP B.4 4г): two threads'
 * setenv never lose a word or free the array the other reads. A program
 * reading `environ` itself while another thread changes it is on its
 * own, as with musl. */
static pthread_mutex_t env_lock = PTHREAD_MUTEX_INITIALIZER;
void __nomad_env_lock(void) { (void)pthread_mutex_lock(&env_lock); }
void __nomad_env_unlock(void) { (void)pthread_mutex_unlock(&env_lock); }

/* Puts `word` (NULL: removes `name`); with `keep` an existing name stays
 * and `word` is freed. */
static int env_put_locked(const char *name, size_t n, char *word, bool keep) {
    static char **owned;
    char ***slot = __nomad_environ_slot(), **env = *slot;
    size_t count = 0, at = (size_t)-1;
    for (; env && env[count]; count++)
        if (strncmp(env[count], name, n) == 0 && env[count][n] == '=')
            at = count;
    if (keep && at != (size_t)-1) {
        free(word);
        return 0;
    }
    if (!word && at == (size_t)-1)
        return 0;
    char **copy = malloc((count + 2) * sizeof *copy);
    if (!copy) {
        errno = ENOMEM;
        return -1;
    }
    size_t k = 0;
    for (size_t i = 0; i < count; i++)
        if (i != at)
            copy[k++] = env[i];
    if (word)
        copy[k++] = word;
    copy[k] = nullptr;
    if (owned == env)
        free(owned);
    *slot = owned = copy;
    return 0;
}
static int env_put(const char *name, size_t n, char *word, bool keep) {
    __nomad_env_lock();
    int r = env_put_locked(name, n, word, keep);
    __nomad_env_unlock();
    return r;
}
int setenv(const char *name, const char *value, int overwrite) {
    size_t n = strlen(name);
    if (!n || strchr(name, '=')) {
        errno = EINVAL;
        return -1;
    }
    char *word = malloc(n + strlen(value) + 2);
    if (!word) {
        errno = ENOMEM;
        return -1;
    }
    sprintf(word, "%s=%s", name, value);
    return env_put(name, n, word, !overwrite);
}
int unsetenv(const char *name) { return env_put(name, strlen(name), nullptr, false); }
int putenv(char *word) {
    char *eq = strchr(word, '=');
    return eq ? env_put(word, (size_t)(eq - word), word, false) : unsetenv(word);
}

int strncasecmp(const char *a, const char *b, size_t n) {
    for (; n; a++, b++, n--) {
        int d = tolower((unsigned char)*a) - tolower((unsigned char)*b);
        if (d || !*a)
            return d;
    }
    return 0;
}
int strcasecmp(const char *a, const char *b) { return strncasecmp(a, b, (size_t)-1); }

/* --- <unistd.h> -------------------------------------------------------- */

ssize_t read(int fd, void *buf, size_t n) { CHECK(posix_read(fd, buf, n)); }
ssize_t write(int fd, const void *buf, size_t n) { CHECK(posix_write(fd, buf, n)); }
int close(int fd) { CHECK(posix_close(fd)); }

/* --- <sys/mman.h> ------------------------------------------------------ */

void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset) {
    if (offset < 0) {
        errno = EINVAL;
        return MAP_FAILED;
    }
    void *mapped = posix_mmap((uintptr_t)addr, len, prot, flags, fd, (size_t)offset);
    if (mapped == MAP_FAILED)
        errno = posix_errno();
    return mapped;
}

int munmap(void *addr, size_t len) { CHECK(posix_munmap((uintptr_t)addr, len)); }
/* The name is only a label on Linux (/proc/self/fd); nomad keeps none. */
int memfd_create(const char *name, unsigned int flags) { (void)name; return posix_memfd_create(flags); }

/* --- <stdlib.h>, <pty.h>: pseudo-terminals ------------------------------ */

int posix_openpt(int flags) { CHECK(posix_pty_open(flags)); }
int grantpt(int fd) { CHECK(posix_pty_ctl(fd, 0)); }
int unlockpt(int fd) { CHECK(posix_pty_ctl(fd, 1)); }
int ptsname_r(int fd, char *buf, size_t len) {
    if (posix_pty_name(fd, buf, len) < 0)
        return posix_errno();
    return 0;
}
char *ptsname(int fd) {
    static char name[32];
    return posix_pty_name(fd, name, sizeof name) < 0 ? (fail(), (char *)0) : name;
}
int openpty(int *master, int *slave, char *name, const struct termios *t, const struct winsize *w) {
    char path[32];
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0)
        return -1;
    if (grantpt(m) < 0 || unlockpt(m) < 0 || posix_pty_name(m, path, sizeof path) < 0) {
        int e = errno ? errno : posix_errno();
        close(m);
        errno = e;
        return -1;
    }
    int s = open(path, O_RDWR | O_NOCTTY);
    if (s < 0) {
        int e = errno;
        close(m);
        errno = e;
        return -1;
    }
    if ((t && tcsetattr(s, TCSANOW, t) < 0) || (w && ioctl(m, TIOCSWINSZ, w) < 0)) {
        int e = errno;
        close(s);
        close(m);
        errno = e;
        return -1;
    }
    if (name) {
        int i = 0;
        for (; path[i]; i++)
            name[i] = path[i];
        name[i] = 0;
    }
    *master = m;
    *slave = s;
    return 0;
}
int mprotect(void *addr, size_t len, int prot) { CHECK(posix_mprotect((uintptr_t)addr, len, prot)); }
int msync(void *addr, size_t len, int flags) { CHECK(posix_msync((uintptr_t)addr, len, flags)); }

/* --- <unistd.h> (continued) -------------------------------------------- */

off_t lseek(int fd, off_t off, int whence) { CHECK(posix_lseek(fd, off, whence)); }
int unlink(const char *path) { CHECK(posix_unlink(path)); }
ssize_t readlink(const char *path, char *buf, size_t size) { CHECK(posix_readlink(path, buf, size)); }
int ftruncate(int fd, off_t size) { CHECK(posix_ftruncate(fd, size)); }
int fsync(int fd) { CHECK(posix_fsync(fd)); }
int fdatasync(int fd) { CHECK(posix_fsync(fd)); }
int rmdir(const char *path) { CHECK(posix_rmdir(path)); }
int symlink(const char *target, const char *path) { CHECK(posix_symlink(target, path)); }
int link(const char *old, const char *new_path) { CHECK(posix_link(old, new_path)); }
/* The box model's bind-only mount plane (2026-12-12): source is an
 * existing directory, the bind lives in the session's own namespace;
 * fstype/data have no word here, flags only MS_BIND. */
int mount(const char *source, const char *target, const char *fstype, unsigned long flags, const void *data) {
    CHECK(posix_mount(source, target, fstype, flags, data));
}
int umount(const char *target) { CHECK(posix_umount(target)); }
int access(const char *path, int mode) {
    (void)mode; /* no permission bits to deny on: existence is the answer */
    struct stat st;
    return posix_stat(path, &st) < 0 ? fail() : 0;
}

/* fopen, remove and rename are the C library's: it has a directory of its
 * own, which moves along. */
uint64_t __nomad_native_chdir(const char *path);
int chdir(const char *path) {
    char now[PATH_MAX];
    if (posix_chdir(path) < 0)
        return fail();
    if (posix_getcwd(now, sizeof now))
        __nomad_native_chdir(now);
    return 0;
}
/* Without a buffer the name comes in one of its own, for free(). */
char *getcwd(char *buf, size_t size) {
    char own[PATH_MAX];
    char *r = buf ? posix_getcwd(buf, size) : posix_getcwd(own, sizeof own);
    if (!r)
        errno = posix_errno();
    return r && !buf ? strdup(own) : r;
}
int dup(int fd) { CHECK(posix_dup(fd)); }
int dup2(int fd, int to) { CHECK(posix_dup2(fd, to)); }
int pipe(int fds[2]) { CHECK(posix_pipe(fds)); }
long sysconf(int name) {
    long value = posix_sysconf(name);
    if (value < 0) {
        int error = posix_errno();
        if (error != 0)
            errno = error;
    }
    return value;
}
size_t confstr(int name, char *buf, size_t len) {
    static const char path[] = "/system/posix/bin";
    if (name != _CS_PATH) {
        errno = EINVAL;
        return 0;
    }
    if (len) {
        size_t n = len < sizeof path ? len - 1 : sizeof path - 1;
        memcpy(buf, path, n);
        buf[n] = 0;
    }
    return sizeof path;
}

int getpagesize(void) { return (int)sysconf(_SC_PAGESIZE); }
int getdtablesize(void) { return (int)sysconf(_SC_OPEN_MAX); }
const char *getprogname(void) { return __nomad_getprogname(); }
int isatty(int fd) {
    int r = posix_isatty(fd);
    if (!r) {
        int e = posix_errno();
        errno = e ? e : ENOTTY;
    }
    return r;
}
pid_t getpid(void) { return (pid_t)posix_getpid(); }
/* lockf(3) over the fcntl record locks (the range runs from the cursor:
 * size bytes on, the rest of the file for 0, before it if negative). */
int lockf(int fd, int op, off_t size) {
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_CUR, .l_start = 0, .l_len = size};
    switch (op) {
    case F_TEST:
        l.l_type = F_RDLCK;
        if (fcntl(fd, F_GETLK, &l) < 0)
            return -1;
        if (l.l_type == F_UNLCK || l.l_pid == getpid())
            return 0;
        errno = EACCES;
        return -1;
    case F_ULOCK:
        l.l_type = F_UNLCK;
        return fcntl(fd, F_SETLK, &l);
    case F_TLOCK:
        return fcntl(fd, F_SETLK, &l);
    case F_LOCK:
        return fcntl(fd, F_SETLKW, &l);
    }
    errno = EINVAL;
    return -1;
}
pid_t getppid(void) { return posix_getppid(); }

/* Process groups and sessions (process model C): srv-exec keeps them. */
int posix_setpgid(int64_t pid, int64_t pgid);
int64_t posix_setsid(void);
int64_t posix_getpgid(int64_t pid, int session);
static pid_t moved(int64_t r) {
    if (r < 0)
        errno = posix_errno();
    return (pid_t)r;
}
int setpgid(pid_t pid, pid_t pgid) { return moved(posix_setpgid(pid, pgid)); }
pid_t setsid(void) { return moved(posix_setsid()); }
pid_t getpgid(pid_t pid) { return moved(posix_getpgid(pid, 0)); }
pid_t getpgrp(void) { return moved(posix_getpgid(0, 0)); }
pid_t getsid(pid_t pid) { return moved(posix_getpgid(pid, 1)); }
int posix_pause(void);
int pause(void) { return moved(posix_pause()); }

/* nomad has no numeric users: a process is its caps. One fixed id keeps
 * ported programs' "is it mine" checks consistent with themselves. */
#define SESSION_ID 1000
uid_t getuid(void) { return SESSION_ID; }
uid_t geteuid(void) { return SESSION_ID; }
gid_t getgid(void) { return SESSION_ID; }
gid_t getegid(void) { return SESSION_ID; }
int setuid(uid_t uid) {
    if (uid == SESSION_ID)
        return 0;
    errno = EPERM;
    return -1;
}
int setgid(gid_t gid) {
    if (gid == SESSION_ID)
        return 0;
    errno = EPERM;
    return -1;
}
char *getlogin(void) { return getenv("USER"); }
int gethostname(char *name, size_t len) {
    static char uts[6][65];
    if (posix_uname(uts) < 0)
        return fail();
    size_t n = strlen(uts[1]);
    if (n >= len) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(name, uts[1], n + 1);
    return 0;
}
long fpathconf(int fd, int name) {
    long r = posix_fpathconf(fd, name);
    if (r < 0) {
        int e = posix_errno();
        if (e)
            errno = e;
    }
    return r;
}
long pathconf(const char *path, int name) {
    long r = posix_pathconf(path, name);
    if (r < 0) {
        int e = posix_errno();
        if (e)
            errno = e;
    }
    return r;
}

unsigned sleep(unsigned seconds) {
    struct timespec ts = {seconds, 0};
    posix_nanosleep(&ts, nullptr);
    return 0;
}
int usleep(unsigned long usec) {
    struct timespec ts = {(time_t)(usec / 1000000), (long)(usec % 1000000) * 1000};
    CHECK(posix_nanosleep(&ts, nullptr));
}
struct fork_handler {
    void (*prepare)(void);
    void (*parent)(void);
    void (*child)(void);
    struct fork_handler *previous;
    struct fork_handler *next;
};

static pthread_mutex_t fork_handlers_lock = PTHREAD_MUTEX_INITIALIZER;
static struct fork_handler *fork_handlers_head, *fork_handlers_tail;

int pthread_atfork(void (*prepare)(void), void (*parent)(void), void (*child)(void)) {
    struct fork_handler *entry = malloc(sizeof(*entry));
    if (!entry)
        return ENOMEM;
    int error = pthread_mutex_lock(&fork_handlers_lock);
    if (error) {
        free(entry);
        return error;
    }
    *entry = (struct fork_handler){prepare, parent, child, fork_handlers_tail, NULL};
    if (fork_handlers_tail)
        fork_handlers_tail->next = entry;
    else
        fork_handlers_head = entry;
    fork_handlers_tail = entry;
    pthread_mutex_unlock(&fork_handlers_lock);
    return 0;
}

pid_t fork(void) {
    int error = pthread_mutex_lock(&fork_handlers_lock);
    if (error) {
        errno = error;
        return -1;
    }
    struct fork_handler *first = fork_handlers_head, *last = fork_handlers_tail;
    pthread_mutex_unlock(&fork_handlers_lock);
    for (struct fork_handler *entry = last; entry; entry = entry->previous)
        if (entry->prepare)
            entry->prepare();
    pid_t pid = posix_fork();
    error = pid < 0 ? posix_errno() : 0;
    for (struct fork_handler *entry = first; entry;) {
        void (*handler)(void) = pid == 0 ? entry->child : entry->parent;
        if (handler)
            handler();
        if (entry == last)
            break;
        entry = entry->next;
    }
    if (pid < 0)
        errno = error;
    return pid;
}

_Noreturn void _exit(int status) { _Exit(status); }

/* --- <fcntl.h>, <sys/stat.h> ------------------------------------------- */

int open(const char *path, int flags, ...) {
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        unsigned mode = va_arg(ap, unsigned);
        va_end(ap);
        CHECK(posix_open_mode(path, flags, mode));
    }
    CHECK(posix_open(path, flags));
}
int creat(const char *path, mode_t mode) {
    CHECK(posix_open_mode(path, O_CREAT | O_WRONLY | O_TRUNC, mode));
}
int fcntl(int fd, int cmd, ...) {
    if (cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW) {
        va_list ap;
        va_start(ap, cmd);
        struct flock *fl = va_arg(ap, struct flock *);
        va_end(ap);
        CHECK(posix_fcntl_lock(fd, cmd, fl));
    }
    int arg = 0;
    if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC || cmd == F_SETFD || cmd == F_SETFL) {
        va_list ap;
        va_start(ap, cmd);
        arg = va_arg(ap, int);
        va_end(ap);
    }
    CHECK(posix_fcntl(fd, cmd, arg));
}
int stat(const char *path, struct stat *st) { CHECK(posix_stat(path, st)); }
int lstat(const char *path, struct stat *st) { CHECK(posix_lstat(path, st)); }
int fstat(int fd, struct stat *st) { CHECK(posix_fstat(fd, st)); }
int mkdir(const char *path, mode_t mode) { CHECK(posix_mkdir_mode(path, mode)); }
int fchmod(int fd, mode_t mode) { CHECK(posix_fchmod(fd, mode)); }
/* The *at calls: libposix looks paths up from the working directory, so
 * a descriptor only goes with an absolute path, which ignores it. */
static int at_base(int dir, const char *path) {
    if (dir == AT_FDCWD || (path && *path == '/'))
        return 0;
    errno = ENOSYS;
    return -1;
}
int fchmodat(int dir, const char *path, mode_t mode, int flags) {
    if (at_base(dir, path))
        return -1;
    CHECK(posix_fchmodat(path, mode, flags));
}
int utimensat(int dir, const char *path, const struct timespec times[2], int flags) {
    if (at_base(dir, path))
        return -1;
    CHECK(posix_utimensat(path, times, flags));
}
int futimens(int fd, const struct timespec times[2]) { CHECK(posix_futimens(fd, times)); }
int getentropy(void *buf, size_t len) { CHECK(posix_getentropy(buf, len)); }
char *realpath(const char *path, char *resolved) {
    char *buf = resolved ? resolved : malloc(PATH_MAX);
    if (!buf) {
        errno = ENOMEM;
        return NULL;
    }
    if (posix_realpath(path, buf, PATH_MAX))
        return buf;
    int error = posix_errno();
    if (!resolved)
        free(buf);
    errno = error;
    return NULL;
}
int truncate(const char *path, off_t size) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = ftruncate(fd, size), error = errno;
    close(fd);
    errno = error;
    return r;
}
int statvfs(const char *path, struct statvfs *st) {
    (void)path, (void)st;
    errno = ENOSYS;
    return -1;
}
int fstatvfs(int fd, struct statvfs *st) {
    (void)fd, (void)st;
    errno = ENOSYS;
    return -1;
}
int sched_yield(void) {
    nomad_task_yield();
    return 0;
}
int strerror_r(int error, char *buf, size_t len) {
    const char *text = strerror(error);
    size_t n = strlen(text);
    if (len == 0)
        return ERANGE;
    size_t kept = n < len ? n : len - 1;
    memcpy(buf, text, kept);
    buf[kept] = 0;
    return n < len ? 0 : ERANGE;
}
int chmod(const char *path, mode_t mode) { CHECK(posix_chmod(path, mode)); }
mode_t umask(mode_t mask) { return posix_umask(mask); }

/* --- <termios.h>, <sys/ioctl.h> ---------------------------------------- */

int tcgetattr(int fd, struct termios *t) { CHECK(posix_tcgetattr(fd, t)); }
int tcsetattr(int fd, int how, const struct termios *t) { CHECK(posix_tcsetattr(fd, how, t)); }
pid_t tcgetpgrp(int fd) { return moved(posix_tcgetpgrp(fd, 0)); }
pid_t tcgetsid(int fd) { return moved(posix_tcgetpgrp(fd, 1)); }
int tcsetpgrp(int fd, pid_t group) { CHECK(posix_tcsetpgrp(fd, group)); }
int tcflush(int fd, int queue) {
    (void)queue;
    return isatty(fd) ? 0 : -1;
}
speed_t cfgetospeed(const struct termios *t) { return t->__c_ospeed; }
speed_t cfgetispeed(const struct termios *t) { return t->__c_ispeed; }
int cfsetospeed(struct termios *t, speed_t s) {
    t->__c_ospeed = s;
    return 0;
}
int cfsetispeed(struct termios *t, speed_t s) {
    t->__c_ispeed = s;
    return 0;
}
int ioctl(int fd, unsigned long req, ...) {
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (req == FIONBIO) {
        int flags = posix_fcntl(fd, F_GETFL, 0);
        if (flags < 0)
            return fail();
        CHECK(posix_fcntl(fd, F_SETFL, *(int *)arg ? flags | O_NONBLOCK : flags & ~O_NONBLOCK));
    }
    CHECK(posix_ioctl(fd, (long)req, arg));
}

/* --- <signal.h> --------------------------------------------------------- */

int sigaction(int sig, const struct sigaction *act, struct sigaction *old) {
    struct posix_sigaction a, o;
    if (act)
        a = (struct posix_sigaction){(unsigned long)act->sa_handler, (unsigned)act->sa_mask, act->sa_flags};
    if (posix_sigaction(sig, act ? &a : nullptr, old ? &o : nullptr) < 0)
        return fail();
    if (old)
        *old = (struct sigaction){{(void (*)(int))o.handler}, o.mask, o.flags};
    return 0;
}
int sigprocmask(int how, const sigset_t *set, sigset_t *old) {
    unsigned s = set ? (unsigned)*set : 0, o = 0;
    if (posix_sigprocmask(how, set ? &s : nullptr, old ? &o : nullptr) < 0)
        return fail();
    if (old)
        *old = o;
    return 0;
}
/* B.3 (2026-12-12): sigsetjmp/siglongjmp — setjmp/longjmp plus the
 * broker's signal mask. A handler that long-jumps out never ran the
 * broker's own mask restore; siglongjmp puts the saved mask back first. */
int sigsetjmp(sigjmp_buf env, int savemask) {
    env->__saved = savemask;
    if (savemask)
        env->__mask = posix_sigmask_save();
    return setjmp(env->__jb);
}
void siglongjmp(sigjmp_buf env, int val) {
    if (env->__saved)
        posix_sigmask_restore((unsigned)env->__mask);
    longjmp(env->__jb, val);
}
static int bad_sig(int sig) { return sig <= 0 || sig >= NSIG; }
int sigemptyset(sigset_t *set) {
    if (!set) {
        errno = EINVAL;
        return -1;
    }
    *set = 0;
    return 0;
}
int sigfillset(sigset_t *set) {
    if (!set) {
        errno = EINVAL;
        return -1;
    }
    *set = ~0ul;
    return 0;
}
int posix_sigpending(unsigned *set);
int sigpending(sigset_t *set) {
    unsigned bits = 0;
    if (!set) {
        errno = EFAULT;
        return -1;
    }
    if (posix_sigpending(&bits) < 0)
        return fail();
    *set = bits;
    return 0;
}
int sigaddset(sigset_t *set, int sig) {
    if (!set || bad_sig(sig)) {
        errno = EINVAL;
        return -1;
    }
    *set |= 1ul << (sig - 1);
    return 0;
}
int sigdelset(sigset_t *set, int sig) {
    if (!set || bad_sig(sig)) {
        errno = EINVAL;
        return -1;
    }
    *set &= ~(1ul << (sig - 1));
    return 0;
}
int sigismember(const sigset_t *set, int sig) {
    if (!set || bad_sig(sig)) {
        errno = EINVAL;
        return -1;
    }
    return (int)((*set >> (sig - 1)) & 1);
}
int kill(pid_t pid, int sig) { CHECK(posix_kill(pid, sig)); }

/* llvm-libc's raise and signal come here in a program with libposix
 * (weak references): one signal table, the one sigaction keeps. */
int posix_raise(int sig);
int __nomad_posix_raise(int sig) { CHECK(posix_raise(sig)); }
void (*__nomad_posix_signal(int sig, void (*handler)(int)))(int) {
    struct sigaction sa = {0}, old;
    sa.sa_handler = handler;
    sa.sa_flags = SA_RESTART; /* signal()'s BSD meaning, as musl */
    if (sigaction(sig, &sa, &old) < 0)
        return SIG_ERR;
    return old.sa_handler;
}
int killpg(pid_t pgrp, int sig) {
    if (pgrp < 0) {
        errno = EINVAL;
        return -1;
    }
    return kill(-pgrp, sig);
}

/* --- <sys/time.h>, <sys/wait.h> ---------------------------------------- */

int clock_gettime(clockid_t clock, struct timespec *ts) { CHECK(posix_clock_gettime(clock, ts)); }
int clock_getres(clockid_t clock, struct timespec *ts) { CHECK(posix_clock_getres(clock, ts)); }
int nanosleep(const struct timespec *req, struct timespec *rem) { CHECK(posix_nanosleep(req, rem)); }

int gettimeofday(struct timeval *tv, void *tz) {
    (void)tz;
    if (!tv)
        return 0;
    struct timespec ts;
    if (posix_clock_gettime(0, &ts) < 0)
        return fail();
    tv->tv_sec = ts.tv_sec;
    tv->tv_usec = ts.tv_nsec / 1000;
    return 0;
}
pid_t waitpid(pid_t pid, int *status, int options) { CHECK(posix_waitpid(pid, status, options)); }
pid_t wait(int *status) { return waitpid(-1, status, 0); }
int posix_waitid(int idtype, long id, siginfo_t *info, int options);
int waitid(idtype_t idtype, id_t id, siginfo_t *info, int options) {
    CHECK(posix_waitid((int)idtype, (long)id, info, options));
}
/* No times: the manager keeps none for a reaped child. */
pid_t wait4(pid_t pid, int *status, int options, struct rusage *usage) {
    pid_t r = waitpid(pid, status, options);
    if (r > 0 && usage)
        memset(usage, 0, sizeof(*usage));
    return r;
}
pid_t wait3(int *status, int options, struct rusage *usage) { return wait4(-1, status, options, usage); }

/* --- <pwd.h> ------------------------------------------------------------ */

static struct passwd session_user(void) {
    char *name = getenv("USER"), *home = getenv("HOME");
    return (struct passwd){
        .pw_name = name ? name : "user",
        .pw_passwd = "*",
        .pw_uid = SESSION_ID,
        .pw_gid = SESSION_ID,
        .pw_gecos = "",
        .pw_dir = home ? home : "/",
        .pw_shell = "",
    };
}
struct passwd *getpwuid(uid_t uid) {
    static struct passwd pw;
    if (uid != SESSION_ID)
        return nullptr;
    pw = session_user();
    return &pw;
}
struct passwd *getpwnam(const char *name) {
    static struct passwd pw;
    if (!name)
        return nullptr;
    pw = session_user();
    return strcmp(name, pw.pw_name) == 0 ? &pw : nullptr;
}

/* The strings live as long as the environment's; `text` is not needed. */
static int entry_of(const struct passwd *pw, struct passwd *entry, struct passwd **found) {
    if (pw)
        *entry = *pw;
    *found = pw ? entry : nullptr;
    return 0;
}
int getpwuid_r(uid_t uid, struct passwd *entry, char *text, size_t size, struct passwd **found) {
    (void)text, (void)size;
    struct passwd pw = session_user();
    return entry_of(uid == SESSION_ID ? &pw : nullptr, entry, found);
}
int getpwnam_r(const char *name, struct passwd *entry, char *text, size_t size, struct passwd **found) {
    (void)text, (void)size;
    struct passwd pw = session_user();
    return entry_of(strcmp(name, pw.pw_name) == 0 ? &pw : nullptr, entry, found);
}

/* --- <wchar.h> ---------------------------------------------------------- */

/* Columns on our terminal: East Asian wide 2, combining marks 0. */
int wcwidth(wchar_t c) {
    unsigned u = (unsigned)c;
    if (u == 0)
        return 0;
    if (u < 0x20 || (u >= 0x7f && u < 0xa0) || u > 0x10ffff)
        return -1;
    if ((u >= 0x300 && u <= 0x36f) || (u >= 0x483 && u <= 0x489) || (u >= 0x200b && u <= 0x200f) ||
        (u >= 0xfe00 && u <= 0xfe0f) || u == 0xfeff)
        return 0;
    bool wide = (u >= 0x1100 && u <= 0x115f) || (u >= 0x2e80 && u <= 0xa4cf && u != 0x303f) ||
                (u >= 0xac00 && u <= 0xd7a3) || (u >= 0xf900 && u <= 0xfaff) || (u >= 0xfe30 && u <= 0xfe6f) ||
                (u >= 0xff00 && u <= 0xff60) || (u >= 0xffe0 && u <= 0xffe6) || (u >= 0x1f300 && u <= 0x1faff) ||
                (u >= 0x20000 && u <= 0x3fffd);
    return wide ? 2 : 1;
}
int wcswidth(const wchar_t *s, size_t n) {
    int total = 0;
    for (; n && *s; s++, n--) {
        int w = wcwidth(*s);
        if (w < 0)
            return -1;
        total += w;
    }
    return total;
}
/* --- <dirent.h> --------------------------------------------------------- */

struct __nomad_dir {
    int fd;
    long at, end; /* the unread records: buf[at..end] */
    struct dirent out;
    alignas(struct dirent) char buf[4096];
};
DIR *fdopendir(int fd) {
    struct stat st;
    if (fstat(fd, &st) < 0)
        return nullptr;
    if (!S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return nullptr;
    }
    DIR *dir = malloc(sizeof *dir);
    if (!dir) {
        errno = ENOMEM;
        return nullptr;
    }
    dir->fd = fd;
    dir->at = dir->end = 0;
    return dir;
}
DIR *opendir(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return nullptr;
    DIR *dir = fdopendir(fd);
    if (!dir) {
        int error = errno;
        close(fd);
        errno = error;
    }
    return dir;
}
struct dirent *readdir(DIR *dir) {
    if (dir->at >= dir->end) {
        long n = posix_getdents(dir->fd, dir->buf, sizeof dir->buf);
        if (n <= 0) {
            if (n < 0)
                errno = posix_errno();
            return nullptr;
        }
        dir->at = 0;
        dir->end = n;
    }
    /* The records are struct dirent's own prefix, d_reclen long. */
    const struct dirent *rec = (const struct dirent *)(dir->buf + dir->at);
    memcpy(&dir->out, rec, rec->d_reclen < sizeof dir->out ? rec->d_reclen : sizeof dir->out);
    dir->at += rec->d_reclen;
    return &dir->out;
}
void rewinddir(DIR *dir) {
    posix_lseek(dir->fd, 0, SEEK_SET);
    dir->at = dir->end = 0;
}
int dirfd(DIR *dir) { return dir->fd; }
int closedir(DIR *dir) {
    int fd = dir->fd;
    free(dir);
    return close(fd);
}

/* -- POSIX threads (ROADMAP B.4 step 5) ----------------------------------
 * The posix_pthread_* exports answer -1 and set libposix's errno; POSIX
 * wants the error number back and errno untouched. */
int posix_pthread_attr_init(pthread_attr_t *attr);
int posix_pthread_attr_setstacksize(pthread_attr_t *attr, size_t size);
size_t posix_pthread_attr_getstacksize(const pthread_attr_t *attr);
int posix_pthread_attr_setdetachstate(pthread_attr_t *attr, int state);
int posix_pthread_create(const pthread_attr_t *attr, uintptr_t (*start)(uintptr_t), uintptr_t arg,
                         uint64_t *out);
int posix_pthread_join(uint64_t thread, uintptr_t *result);
int posix_pthread_detach(uint64_t thread);
uint64_t posix_pthread_self(void);
int posix_pthread_equal(uint64_t a, uint64_t b);
_Noreturn void posix_pthread_exit(uintptr_t result);
int posix_pthread_mutex_init(pthread_mutex_t *mutex, int kind);
int posix_pthread_mutex_lock(pthread_mutex_t *mutex);
int posix_pthread_mutex_trylock(pthread_mutex_t *mutex);
int posix_pthread_mutex_unlock(pthread_mutex_t *mutex);
int posix_pthread_cond_init(pthread_cond_t *cond);
int posix_pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex);
int posix_pthread_cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex, const struct timespec *abstime);
int posix_pthread_cond_signal(pthread_cond_t *cond);
int posix_pthread_cond_broadcast(pthread_cond_t *cond);
int posix_pthread_once(pthread_once_t *once, void (*init)(void));
int posix_pthread_key_create(size_t *key, void (*destructor)(void *));
int posix_pthread_key_delete(size_t key);
int posix_pthread_setspecific(size_t key, uintptr_t value);
uintptr_t posix_pthread_getspecific(size_t key);

static int pthread_answer(int r) {
    if (r >= 0)
        return 0;
    int saved = errno, e = posix_errno();
    errno = saved;
    return e ? e : EINVAL;
}

int pthread_attr_init(pthread_attr_t *attr) { return pthread_answer(posix_pthread_attr_init(attr)); }
int pthread_attr_destroy(pthread_attr_t *attr) {
    (void)attr;
    return 0;
}
int pthread_attr_setstacksize(pthread_attr_t *attr, size_t size) {
    return pthread_answer(posix_pthread_attr_setstacksize(attr, size));
}
int pthread_attr_getstacksize(const pthread_attr_t *attr, size_t *size) {
    if (!attr || !size)
        return EINVAL;
    *size = posix_pthread_attr_getstacksize(attr);
    return 0;
}
int pthread_attr_setdetachstate(pthread_attr_t *attr, int state) {
    return pthread_answer(posix_pthread_attr_setdetachstate(attr, state));
}
int pthread_attr_getdetachstate(const pthread_attr_t *attr, int *state) {
    if (!attr || !state)
        return EINVAL;
    *state = attr->__detached;
    return 0;
}

int pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start)(void *), void *arg) {
    /* void *(*)(void *) and uintptr_t (*)(uintptr_t) pass and return one
     * register word the same way. */
    return pthread_answer(
        posix_pthread_create(attr, (uintptr_t (*)(uintptr_t))(void *)start, (uintptr_t)arg, thread));
}
int pthread_join(pthread_t thread, void **result) {
    uintptr_t r = 0;
    int e = pthread_answer(posix_pthread_join(thread, &r));
    if (!e && result)
        *result = (void *)r;
    return e;
}
int pthread_detach(pthread_t thread) { return pthread_answer(posix_pthread_detach(thread)); }
pthread_t pthread_self(void) { return posix_pthread_self(); }
int pthread_equal(pthread_t a, pthread_t b) { return posix_pthread_equal(a, b); }
_Noreturn void pthread_exit(void *result) { posix_pthread_exit((uintptr_t)result); }

int pthread_mutexattr_init(pthread_mutexattr_t *attr) {
    if (!attr)
        return EINVAL;
    attr->__kind = PTHREAD_MUTEX_DEFAULT;
    return 0;
}
int pthread_mutexattr_destroy(pthread_mutexattr_t *attr) {
    (void)attr;
    return 0;
}
int pthread_mutexattr_settype(pthread_mutexattr_t *attr, int kind) {
    if (!attr || kind < PTHREAD_MUTEX_NORMAL || kind > PTHREAD_MUTEX_RECURSIVE)
        return EINVAL;
    attr->__kind = kind;
    return 0;
}
int pthread_mutexattr_gettype(const pthread_mutexattr_t *attr, int *kind) {
    if (!attr || !kind)
        return EINVAL;
    *kind = attr->__kind;
    return 0;
}
int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr) {
    return pthread_answer(posix_pthread_mutex_init(mutex, attr ? attr->__kind : PTHREAD_MUTEX_DEFAULT));
}
int pthread_mutex_destroy(pthread_mutex_t *mutex) { return mutex && mutex->__lock ? EBUSY : 0; }
int pthread_mutex_lock(pthread_mutex_t *mutex) { return pthread_answer(posix_pthread_mutex_lock(mutex)); }
int pthread_mutex_trylock(pthread_mutex_t *mutex) { return pthread_answer(posix_pthread_mutex_trylock(mutex)); }
int pthread_mutex_unlock(pthread_mutex_t *mutex) { return pthread_answer(posix_pthread_mutex_unlock(mutex)); }

int pthread_condattr_init(pthread_condattr_t *attr) {
    if (!attr)
        return EINVAL;
    attr->__unused = 0;
    return 0;
}
int pthread_condattr_destroy(pthread_condattr_t *attr) {
    (void)attr;
    return 0;
}
int pthread_cond_init(pthread_cond_t *cond, const pthread_condattr_t *attr) {
    (void)attr;
    return pthread_answer(posix_pthread_cond_init(cond));
}
int pthread_cond_destroy(pthread_cond_t *cond) { return cond && cond->__waiters ? EBUSY : 0; }
int pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex) {
    return pthread_answer(posix_pthread_cond_wait(cond, mutex));
}
int pthread_cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex, const struct timespec *abstime) {
    return pthread_answer(posix_pthread_cond_timedwait(cond, mutex, abstime));
}
int pthread_cond_signal(pthread_cond_t *cond) { return pthread_answer(posix_pthread_cond_signal(cond)); }
int pthread_cond_broadcast(pthread_cond_t *cond) { return pthread_answer(posix_pthread_cond_broadcast(cond)); }

int pthread_once(pthread_once_t *once, void (*init)(void)) { return pthread_answer(posix_pthread_once(once, init)); }
int pthread_key_create(pthread_key_t *key, void (*destructor)(void *)) {
    size_t k = 0;
    int e = pthread_answer(posix_pthread_key_create(&k, destructor));
    if (!e)
        *key = (pthread_key_t)k;
    return e;
}
int pthread_key_delete(pthread_key_t key) { return pthread_answer(posix_pthread_key_delete(key)); }
int pthread_setspecific(pthread_key_t key, const void *value) {
    return pthread_answer(posix_pthread_setspecific(key, (uintptr_t)value));
}
void *pthread_getspecific(pthread_key_t key) { return (void *)posix_pthread_getspecific(key); }
