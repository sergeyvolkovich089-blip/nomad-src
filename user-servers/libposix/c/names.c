/* libposix's POSIX names for C programs: bare-named wrappers over the
 * posix_* exports (libposix/src/real.rs). Each moves libposix's errno
 * into the C errno on failure. What nomad does not have answers ENOSYS
 * (fork, exec, link, fdopen) rather than pretending. */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

int posix_errno(void);
int posix_open(const char *path, int flags);
int posix_open_mode(const char *path, int flags, unsigned mode);
int posix_close(int fd);
long posix_read(int fd, void *buf, size_t n);
long posix_write(int fd, const void *buf, size_t n);
long posix_lseek(int fd, long off, int whence);
int posix_dup(int fd);
int posix_dup2(int fd, int to);
int posix_unlink(const char *path);
int posix_rmdir(const char *path);
int posix_mkdir(const char *path);
int posix_mkdir_mode(const char *path, unsigned mode);
int posix_chdir(const char *path);
int posix_chmod(const char *path, unsigned mode);
unsigned posix_umask(unsigned mask);
int posix_stat(const char *path, struct stat *st);
int posix_lstat(const char *path, struct stat *st);
int posix_fstat(int fd, struct stat *st);
char *posix_getcwd(char *buf, size_t size);
int posix_isatty(int fd);
long posix_getpid(void);
int posix_kill(long pid, int sig);
int posix_fcntl(int fd, int cmd, int arg);
int posix_ioctl(int fd, long req, void *arg);
long posix_fpathconf(int fd, int name);
long posix_pathconf(const char *path, int name);
int posix_tcgetattr(int fd, struct termios *t);
int posix_tcsetattr(int fd, int how, const struct termios *t);
int posix_clock_gettime(int clock, struct timespec *ts);
int posix_nanosleep(const struct timespec *req, struct timespec *rem);
struct posix_sigaction {
    unsigned long handler;
    unsigned mask;
    int flags;
};
int posix_sigaction(int sig, const struct posix_sigaction *act, struct posix_sigaction *old);
int posix_sigprocmask(int how, const unsigned *set, unsigned *old);
int posix_uname(void *out);
long posix_waitpid(long pid, int *status, int flags);

static int fail(void) {
    errno = posix_errno();
    return -1;
}
#define CHECK(expr)                                                                                                    \
    do {                                                                                                               \
        long r_ = (long)(expr);                                                                                        \
        return r_ < 0 ? fail() : r_;                                                                                   \
    } while (0)
static int nosys(void) {
    errno = ENOSYS;
    return -1;
}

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

int fileno(FILE *f) {
    if (f == stdin)
        return 0;
    if (f == stdout)
        return 1;
    if (f == stderr)
        return 2;
    errno = EBADF;
    return -1;
}

FILE *fdopen(int fd, const char *mode) {
    (void)fd;
    (void)mode;
    errno = ENOSYS;
    return nullptr;
}

/* --- <unistd.h> -------------------------------------------------------- */

ssize_t read(int fd, void *buf, size_t n) { CHECK(posix_read(fd, buf, n)); }
ssize_t write(int fd, const void *buf, size_t n) { CHECK(posix_write(fd, buf, n)); }
int close(int fd) { CHECK(posix_close(fd)); }
off_t lseek(int fd, off_t off, int whence) { CHECK(posix_lseek(fd, off, whence)); }
int unlink(const char *path) { CHECK(posix_unlink(path)); }
int rmdir(const char *path) { CHECK(posix_rmdir(path)); }
int link(const char *old, const char *new_path) {
    (void)old;
    (void)new_path;
    return nosys();
}
int access(const char *path, int mode) {
    (void)mode; /* no permission bits to deny on: existence is the answer */
    struct stat st;
    return posix_stat(path, &st) < 0 ? fail() : 0;
}
int chdir(const char *path) { CHECK(posix_chdir(path)); }
char *getcwd(char *buf, size_t size) {
    char *r = posix_getcwd(buf, size);
    if (!r)
        errno = posix_errno();
    return r;
}
int dup(int fd) { CHECK(posix_dup(fd)); }
int dup2(int fd, int to) { CHECK(posix_dup2(fd, to)); }
int isatty(int fd) {
    int r = posix_isatty(fd);
    if (!r) {
        int e = posix_errno();
        errno = e ? e : ENOTTY;
    }
    return r;
}
pid_t getpid(void) { return (pid_t)posix_getpid(); }
pid_t getppid(void) { return 1; }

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
pid_t fork(void) { return nosys(); }
int execl(const char *path, const char *arg, ...) {
    (void)path;
    (void)arg;
    return nosys();
}
int execv(const char *path, char *const argv[]) {
    (void)path;
    (void)argv;
    return nosys();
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
    if (cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW)
        return nosys(); /* no record locks yet */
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
int chmod(const char *path, mode_t mode) { CHECK(posix_chmod(path, mode)); }
mode_t umask(mode_t mask) { return posix_umask(mask); }

/* --- <termios.h>, <sys/ioctl.h> ---------------------------------------- */

int tcgetattr(int fd, struct termios *t) { CHECK(posix_tcgetattr(fd, t)); }
int tcsetattr(int fd, int how, const struct termios *t) { CHECK(posix_tcsetattr(fd, how, t)); }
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
        *old = (struct sigaction){(void (*)(int))o.handler, o.mask, o.flags};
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

/* --- <sys/time.h>, <sys/wait.h> ---------------------------------------- */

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
