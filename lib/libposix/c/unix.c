/* The rest of what Unix programs take for granted: text helpers, streams
 * over descriptors, commands for the shell, times, limits. What Nomad does
 * not have is refused, not pretended. Regular expressions, glob, getopt and
 * nftw are musl's (contrib/musl). */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <langinfo.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

int posix_errno(void);
unsigned posix_alarm(unsigned seconds);
int posix_chown(const char *path, int uid, int gid);
int posix_fchown(int fd, int uid, int gid);
int posix_lchown(const char *path, int uid, int gid);
int posix_getrlimit(int what, struct rlimit *limit);
int posix_setrlimit(int what, const struct rlimit *limit);
int posix_sigsuspend(const unsigned *set);
int posix_uname(void *names);
int posix_ppoll(struct pollfd *fds, size_t n, int timeout, const unsigned *set);
long posix_fd_origin(int fd, char *buf, size_t len);

static int answer(int r) {
    if (r < 0)
        errno = posix_errno();
    return r;
}

static int refuse(int error) {
    errno = error;
    return -1;
}

/* --- <string.h>, <strings.h> ------------------------------------------- */

char *strtok_r(char *restrict text, const char *restrict between, char **restrict rest) {
    if (!text)
        text = *rest;
    if (!text)
        return nullptr;
    text += strspn(text, between);
    if (!*text)
        return *rest = nullptr;
    char *end = text + strcspn(text, between);
    *rest = *end ? end + 1 : nullptr;
    *end = '\0';
    return text;
}

char *strsep(char **text, const char *between) {
    char *word = *text;
    if (!word)
        return nullptr;
    char *end = word + strcspn(word, between);
    *text = *end ? end + 1 : nullptr;
    *end = '\0';
    return word;
}

char *stpcpy(char *restrict to, const char *restrict from) {
    size_t n = strlen(from);
    return (char *)memcpy(to, from, n + 1) + n;
}

char *stpncpy(char *restrict to, const char *restrict from, size_t n) {
    size_t have = strnlen(from, n);
    memcpy(to, from, have);
    memset(to + have, 0, n - have);
    return to + have;
}

size_t strnlen(const char *text, size_t most) {
    const char *end = memchr(text, 0, most);
    return end ? (size_t)(end - text) : most;
}

size_t strlcpy(char *restrict to, const char *restrict from, size_t size) {
    size_t n = strlen(from);
    if (size) {
        size_t k = n < size ? n : size - 1;
        memcpy(to, from, k);
        to[k] = '\0';
    }
    return n;
}

size_t strlcat(char *restrict to, const char *restrict from, size_t size) {
    size_t n = strnlen(to, size);
    return n == size ? n + strlen(from) : n + strlcpy(to + n, from, size - n);
}

char *strchrnul(const char *text, int c) {
    const char *at = strchr(text, c);
    return (char *)(at ? at : text + strlen(text));
}

char *strcasestr(const char *text, const char *part) {
    size_t n = strlen(part);
    for (; strncasecmp(text, part, n) != 0; text++)
        if (!*text)
            return nullptr;
    return (char *)text;
}

void *memmem(const void *data, size_t n, const void *part, size_t m) {
    const unsigned char *at = data, *first = part;
    if (m == 0)
        return (void *)data;
    while (n >= m) {
        const unsigned char *hit = memchr(at, *first, n - m + 1);
        if (!hit)
            return nullptr;
        if (memcmp(hit, part, m) == 0)
            return (void *)hit;
        n -= (size_t)(hit + 1 - at);
        at = hit + 1;
    }
    return nullptr;
}

void *memrchr(const void *data, int c, size_t n) {
    const unsigned char *at = data;
    while (n--)
        if (at[n] == (unsigned char)c)
            return (void *)(at + n);
    return nullptr;
}

void *mempcpy(void *restrict to, const void *restrict from, size_t n) { return (char *)memcpy(to, from, n) + n; }

int ffs(int word) { return __builtin_ffs(word); }
char *index(const char *text, int c) { return strchr(text, c); }
char *rindex(const char *text, int c) { return strrchr(text, c); }
void bzero(void *to, size_t n) { memset(to, 0, n); }
void bcopy(const void *from, void *to, size_t n) { memmove(to, from, n); }
int bcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }

char *strsignal(int sig) {
    static const char *const names[NSIG] = {
        [SIGHUP] = "Hangup", [SIGINT] = "Interrupt", [SIGQUIT] = "Quit", [SIGILL] = "Illegal instruction",
        [SIGTRAP] = "Trace/breakpoint trap", [SIGABRT] = "Aborted", [SIGBUS] = "Bus error",
        [SIGFPE] = "Arithmetic exception", [SIGKILL] = "Killed", [SIGUSR1] = "User defined signal 1",
        [SIGSEGV] = "Segmentation fault", [SIGUSR2] = "User defined signal 2", [SIGPIPE] = "Broken pipe",
        [SIGALRM] = "Alarm clock", [SIGTERM] = "Terminated", [SIGCHLD] = "Child process status",
        [SIGCONT] = "Continued", [SIGSTOP] = "Stopped (signal)", [SIGTSTP] = "Stopped",
        [SIGTTIN] = "Stopped (tty input)", [SIGTTOU] = "Stopped (tty output)", [SIGWINCH] = "Window changed",
    };
    return (char *)(sig > 0 && sig < NSIG && names[sig] ? names[sig] : "Unknown signal");
}

/* --- <stdio.h> ---------------------------------------------------------- */

ssize_t getdelim(char **restrict line, size_t *restrict size, int end, FILE *restrict stream) {
    if (!line || !size)
        return refuse(EINVAL);
    if (!*line)
        *size = 0;
    size_t n = 0;
    for (;;) {
        if (*size - n < 2) {
            size_t more = *size < 64 ? 128 : *size * 2;
            char *grown = realloc(*line, more);
            if (!grown)
                return refuse(ENOMEM);
            *line = grown;
            *size = more;
        }
        int c = getc(stream);
        if (c == EOF) {
            (*line)[n] = '\0';
            return n && !ferror(stream) ? (ssize_t)n : -1;
        }
        (*line)[n++] = (char)c;
        if (c == end) {
            (*line)[n] = '\0';
            return (ssize_t)n;
        }
    }
}

ssize_t getline(char **restrict line, size_t *restrict size, FILE *restrict stream) {
    return getdelim(line, size, '\n', stream);
}

int vasprintf(char **out, const char *format, va_list args) {
    va_list again;
    va_copy(again, args);
    int n = vsnprintf(nullptr, 0, format, again);
    va_end(again);
    *out = nullptr;
    if (n < 0)
        return -1;
    if (!(*out = malloc((size_t)n + 1)))
        return refuse(ENOMEM);
    return vsnprintf(*out, (size_t)n + 1, format, args);
}

int asprintf(char **out, const char *format, ...) {
    va_list args;
    va_start(args, format);
    int n = vasprintf(out, format, args);
    va_end(args);
    return n;
}

int vdprintf(int fd, const char *restrict format, va_list args) {
    char *text;
    int n = vasprintf(&text, format, args);
    for (int at = 0; at < n;) {
        ssize_t k = write(fd, text + at, (size_t)(n - at));
        if (k < 0 && errno != EINTR) {
            n = -1;
            break;
        }
        at += k > 0 ? (int)k : 0;
    }
    int error = errno;
    free(text);
    errno = error;
    return n;
}

int dprintf(int fd, const char *restrict format, ...) {
    va_list args;
    va_start(args, format);
    int n = vdprintf(fd, format, args);
    va_end(args);
    return n;
}

/* --- Commands for the shell --------------------------------------------- */

struct command {
    FILE *stream;
    pid_t pid;
    struct command *next;
};
static struct command *commands;
static pthread_mutex_t commands_lock = PTHREAD_MUTEX_INITIALIZER;

FILE *popen(const char *command, const char *mode) {
    bool reads = mode[0] == 'r';
    if ((!reads && mode[0] != 'w') || (mode[1] && mode[1] != 'e')) {
        errno = EINVAL;
        return nullptr;
    }
    struct command *c = malloc(sizeof *c);
    int ends[2];
    if (!c)
        return nullptr;
    if (pipe(ends) < 0) {
        free(c);
        return nullptr;
    }
    int ours = ends[reads ? 0 : 1], theirs = ends[reads ? 1 : 0];
    fcntl(ours, F_SETFD, FD_CLOEXEC);
    int error;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    pthread_mutex_lock(&commands_lock);
    /* The command holds no end of the other commands' pipes. */
    error = 0;
    for (struct command *other = commands; other && !error; other = other->next)
        if (fileno(other->stream) != (reads ? STDOUT_FILENO : STDIN_FILENO))
            error = posix_spawn_file_actions_addclose(&actions, fileno(other->stream));
    if (!error)
        error = posix_spawn_file_actions_adddup2(&actions, theirs, reads ? STDOUT_FILENO : STDIN_FILENO);
    if (!error && theirs != (reads ? STDOUT_FILENO : STDIN_FILENO))
        error = posix_spawn_file_actions_addclose(&actions, theirs);
    if (!error)
        error = posix_spawn(&c->pid, "/bin/sh", &actions, nullptr,
                            (char *const[]){"sh", "-c", (char *)command, nullptr}, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(theirs);
    c->stream = error ? nullptr : fdopen(ours, reads ? "r" : "w");
    if (c->stream) {
        c->next = commands;
        commands = c;
    }
    pthread_mutex_unlock(&commands_lock);
    if (c->stream)
        return c->stream;
    error = error ? error : errno;
    close(ours);
    free(c);
    errno = error;
    return nullptr;
}

int pclose(FILE *stream) {
    pthread_mutex_lock(&commands_lock);
    struct command **at = &commands;
    while (*at && (*at)->stream != stream)
        at = &(*at)->next;
    struct command *c = *at;
    if (c)
        *at = c->next;
    pthread_mutex_unlock(&commands_lock);
    if (!c)
        return refuse(ECHILD);
    pid_t pid = c->pid;
    free(c);
    fclose(stream);
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return status;
}

int system(const char *command) {
    if (!command)
        return access("/bin/sh", X_OK) == 0 || access("/system/posix/bin/sh", X_OK) == 0;
    /* The caller waits as if the command were itself: ^C is the command's. */
    struct sigaction ignore = {.sa_handler = SIG_IGN}, interrupt, quit;
    sigset_t child, before;
    sigemptyset(&child);
    sigaddset(&child, SIGCHLD);
    sigaction(SIGINT, &ignore, &interrupt);
    sigaction(SIGQUIT, &ignore, &quit);
    sigprocmask(SIG_BLOCK, &child, &before);

    posix_spawnattr_t attr;
    sigset_t reset;
    sigemptyset(&reset);
    if (interrupt.sa_handler != SIG_IGN)
        sigaddset(&reset, SIGINT);
    if (quit.sa_handler != SIG_IGN)
        sigaddset(&reset, SIGQUIT);
    posix_spawnattr_init(&attr);
    posix_spawnattr_setsigmask(&attr, &before);
    posix_spawnattr_setsigdefault(&attr, &reset);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    pid_t pid;
    int status = -1;
    int error = posix_spawn(&pid, "/bin/sh", nullptr, &attr,
                            (char *const[]){"sh", "-c", (char *)command, nullptr}, environ);
    if (!error)
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
            ;
    posix_spawnattr_destroy(&attr);
    sigaction(SIGINT, &interrupt, nullptr);
    sigaction(SIGQUIT, &quit, nullptr);
    sigprocmask(SIG_SETMASK, &before, nullptr);
    if (error)
        errno = error;
    return status;
}

pid_t vfork(void) { return fork(); }

/* --- <stdlib.h> ---------------------------------------------------------- */

int mblen(const char *text, size_t n) { return mbtowc(nullptr, text, n); }

int clearenv(void) {
    while (environ && *environ) {
        size_t n = strcspn(*environ, "=");
        char *name = strndup(*environ, n);
        if (!name)
            return -1;
        int r = unsetenv(name);
        free(name);
        if (r < 0)
            return -1;
    }
    return 0;
}

/* Gives the XXXXXX before the last `suffix` bytes of `name` other letters,
 * until `make` succeeds. */
static int named(char *name, int suffix, int flags, int (*make)(const char *, int)) {
    static const char letters[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    size_t n = strlen(name);
    if (suffix < 0 || n < 6 + (size_t)suffix || memcmp(name + n - (size_t)suffix - 6, "XXXXXX", 6) != 0)
        return refuse(EINVAL);
    char *at = name + n - (size_t)suffix - 6;
    for (int tries = 0; tries < 100; tries++) {
        unsigned char random[6];
        if (getentropy(random, sizeof random) < 0)
            return -1;
        for (int i = 0; i < 6; i++)
            at[i] = letters[random[i] % (sizeof letters - 1)];
        int r = make(name, flags);
        if (r >= 0 || errno != EEXIST)
            return r;
    }
    return -1;
}
static int make_file(const char *name, int flags) { return open(name, flags | O_RDWR | O_CREAT | O_EXCL, 0600); }
static int make_dir(const char *name, int flags) { return (void)flags, mkdir(name, 0700); }
static int make_none(const char *name, int flags) {
    struct stat st;
    (void)flags;
    if (lstat(name, &st) == 0)
        return refuse(EEXIST);
    return errno == ENOENT ? 0 : -1;
}
int mkostemps(char *name, int suffix, int flags) { return named(name, suffix, flags & ~O_ACCMODE, make_file); }
int mkstemps(char *name, int suffix) { return named(name, suffix, 0, make_file); }
int mkostemp(char *name, int flags) { return mkostemps(name, 0, flags); }
int mkstemp(char *name) { return mkstemps(name, 0); }
char *mkdtemp(char *name) { return named(name, 0, 0, make_dir) < 0 ? nullptr : name; }
char *mktemp(char *name) {
    if (named(name, 0, 0, make_none) < 0)
        *name = '\0';
    return name;
}

FILE *tmpfile(void) {
    char name[] = P_tmpdir "/tmpXXXXXX";
    int fd = mkostemp(name, O_CLOEXEC);
    if (fd < 0)
        return nullptr;
    unlink(name);
    FILE *stream = fdopen(fd, "w+");
    if (!stream)
        close(fd);
    return stream;
}

char *tmpnam(char *name) {
    static char own[L_tmpnam];
    name = strcpy(name ? name : own, P_tmpdir "/tmpXXXXXX");
    return *mktemp(name) ? name : nullptr;
}

static _Atomic uint64_t random_state = 1;
static uint64_t mix(uint64_t z) {
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}
void srandom(unsigned seed) { random_state = seed; }
long random(void) { return (long)(mix(random_state += UINT64_C(0x9e3779b97f4a7c15)) >> 33); }
int rand_r(unsigned *seed) { return (int)(mix(*seed = *seed * 1103515245 + 12345) >> 33) & RAND_MAX; }

/* --- Users, owners, special files ---------------------------------------- */

int getgroups(int size, gid_t groups[]) {
    (void)size, (void)groups;
    return 0;
}
/* A user is in the group of their own alone. */
int getgrouplist(const char *user, gid_t group, gid_t *groups, int *count) {
    (void)user;
    const int room = *count;
    *count = 1;
    if (room < 1)
        return -1;
    *groups = group;
    return 1;
}
int initgroups(const char *user, gid_t group) {
    (void)user, (void)group;
    return refuse(EPERM);
}
int setgroups(size_t n, const gid_t *groups) {
    (void)n, (void)groups;
    return refuse(EPERM);
}
int chown(const char *path, uid_t uid, gid_t gid) { return answer(posix_chown(path, (int)uid, (int)gid)); }
int lchown(const char *path, uid_t uid, gid_t gid) { return answer(posix_lchown(path, (int)uid, (int)gid)); }
int fchown(int fd, uid_t uid, gid_t gid) { return answer(posix_fchown(fd, (int)uid, (int)gid)); }
int seteuid(uid_t uid) { return setuid(uid); }
int setegid(gid_t gid) { return setgid(gid); }
int chroot(const char *path) {
    (void)path;
    return refuse(EPERM);
}
int fchdir(int fd) {
    char path[PATH_MAX];
    return answer((int)posix_fd_origin(fd, path, sizeof path)) < 0 ? -1 : chdir(path);
}
int mknod(const char *path, mode_t mode, dev_t device) {
    (void)path, (void)mode, (void)device;
    return refuse(ENOSYS);
}
int mkfifo(const char *path, mode_t mode) { return mknod(path, mode | S_IFIFO, 0); }
/* Volumes are mounted in the root, and fsync of any directory of a volume
   makes the whole of it durable. */
void sync(void) {
    const int saved = errno;
    DIR *root = opendir("/");
    for (struct dirent *entry; root && (entry = readdir(root));) {
        char path[sizeof entry->d_name + 1] = "/";
        strcat(path, entry->d_name);
        const int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd >= 0) {
            fsync(fd);
            close(fd);
        }
    }
    if (root)
        closedir(root);
    errno = saved;
}

int ttyname_r(int fd, char *name, size_t size) {
    static const char tty[] = "/dev/tty";
    if (!isatty(fd))
        return ENOTTY;
    if (size < sizeof tty)
        return ERANGE;
    memcpy(name, tty, sizeof tty);
    return 0;
}
char *ttyname(int fd) {
    static char name[16];
    int error = ttyname_r(fd, name, sizeof name);
    if (error)
        errno = error;
    return error ? nullptr : name;
}

/* The C locale, in UTF-8: the only one there is. */
char *nl_langinfo(nl_item item) {
    static const char *const time[] = {
        "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday",
        "Friday", "Saturday", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November",
        "December", "AM", "PM", "%a %b %e %T %Y", "%m/%d/%y", "%H:%M:%S", "%I:%M:%S %p",
    };
    unsigned at = (unsigned)item - ABDAY_1;
    const char *text = at < sizeof time / sizeof *time ? time[at] : "";
    switch (item) {
    case CODESET:
        text = "UTF-8";
        break;
    case RADIXCHAR:
        text = ".";
        break;
    case YESEXPR:
        text = "^[yY]";
        break;
    case NOEXPR:
        text = "^[nN]";
        break;
    default:
        break;
    }
    return (char *)text;
}

/* --- Times, limits, signals ---------------------------------------------- */

int uname(struct utsname *names) { return answer(posix_uname(names)); }
unsigned alarm(unsigned seconds) { return posix_alarm(seconds); }
int getrlimit(int what, struct rlimit *limit) { return answer(posix_getrlimit(what, limit)); }
int setrlimit(int what, const struct rlimit *limit) { return answer(posix_setrlimit(what, limit)); }

int getrusage(int who, struct rusage *usage) {
    if (who != RUSAGE_SELF && who != RUSAGE_CHILDREN)
        return refuse(EINVAL);
    *usage = (struct rusage){0};
    if (who == RUSAGE_SELF) {
        long us = (long)((double)clock() * (1e6 / CLOCKS_PER_SEC));
        usage->ru_utime = (struct timeval){us / 1000000, us % 1000000};
    }
    return 0;
}

/* The program's own processor time; nobody keeps the children's. */
clock_t times(struct tms *used) {
    long per = sysconf(_SC_CLK_TCK);
    struct timespec now;
    *used = (struct tms){.tms_utime = (clock_t)((double)clock() * (double)per / CLOCKS_PER_SEC)};
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return (clock_t)-1;
    return (clock_t)(now.tv_sec * per + now.tv_nsec / (1000000000L / per));
}

int clock_settime(clockid_t clock, const struct timespec *ts) {
    (void)clock, (void)ts;
    return refuse(EPERM);
}
int settimeofday(const struct timeval *tv, const struct timezone *tz) {
    (void)tv, (void)tz;
    return refuse(EPERM);
}

static struct timespec *in_ns(const struct timeval from[2], struct timespec to[2]) {
    for (int i = 0; from && i < 2; i++)
        to[i] = (struct timespec){from[i].tv_sec, from[i].tv_usec * 1000};
    return from ? to : nullptr;
}
int utimes(const char *path, const struct timeval times[2]) {
    struct timespec ns[2];
    return utimensat(AT_FDCWD, path, in_ns(times, ns), 0);
}
int futimes(int fd, const struct timeval times[2]) {
    struct timespec ns[2];
    return futimens(fd, in_ns(times, ns));
}
int utime(const char *path, const struct utimbuf *times) {
    struct timespec ns[2] = {{times ? times->actime : 0, 0}, {times ? times->modtime : 0, 0}};
    return utimensat(AT_FDCWD, path, times ? ns : nullptr, 0);
}

int ppoll(struct pollfd *fds, nfds_t n, const struct timespec *timeout, const sigset_t *mask) {
    int ms = -1;
    if (timeout) {
        if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= 1000000000L)
            return refuse(EINVAL);
        ms = timeout->tv_sec >= INT_MAX / 1000 ? INT_MAX
                                               : (int)(timeout->tv_sec * 1000 + (timeout->tv_nsec + 999999) / 1000000);
    }
    return answer(posix_ppoll(fds, n, ms, (const unsigned *)mask));
}
int sigsuspend(const sigset_t *set) { return answer(posix_sigsuspend((const unsigned *)set)); }
