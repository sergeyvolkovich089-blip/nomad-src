/* The exec family and posix_spawn (ROADMAP B.4, process model B).
 *
 * An image is a signed program srv-exec launches. A script (`#!`) runs
 * its interpreter (a signed program itself) with the script's path as an
 * argument; a file that is neither a program nor a `#!` script is
 * ENOEXEC, and the PATH searching calls then run it with /bin/sh, as
 * POSIX asks. The signal state the new image gets (mask, ignored,
 * pending) libposix passes in the birth blob. */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int posix_errno(void);
int posix_execve(const char *path, char *const argv[], char *const envp[]);
long posix_fd_origin(int fd, char *buf, size_t len);
int posix_fexecve(int fd, char *const argv[], char *const envp[]);

struct __nomad_spawn_action {
    unsigned kind; /* 0 dup2, 1 open, 2 close (libposix's CSpawnAction) */
    int fd;
    int arg;
    const char *path;
    unsigned mode; /* open: the mode of a created file */
};
int posix_spawn_ex(int64_t *pid, const char *path, char *const argv[], char *const envp[],
                   const struct __nomad_spawn_action *actions, size_t n, unsigned flags, unsigned sigmask,
                   unsigned sigdefault, int64_t pgroup);

#define ARGS_MAX 4096
#define POSIX_BIN "/system/posix/bin/"
#define DEFAULT_PATH "/bin:/usr/bin"
#define SHELL "/bin/sh"

/* -- what an image is ---------------------------------------------------- */

enum kind { PROGRAM, SCRIPT, NOT_EXECUTABLE, UNREADABLE };

/* A script's interpreter line: the interpreter and its one optional
 * argument, in `line`. */
struct script {
    char line[256];
    char *interp;
    char *arg;
};

static enum kind image_kind(const char *path, struct script *s) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return UNREADABLE; /* a module name of the boot pack, or no file */
    ssize_t n = read(fd, s->line, sizeof s->line - 1);
    int saved = errno;
    close(fd);
    errno = saved;
    if (n < 0)
        return UNREADABLE;
    s->line[n] = 0;
    if (n >= 4 && memcmp(s->line, "\x7f" "ELF", 4) == 0)
        return PROGRAM;
    if (n < 2 || s->line[0] != '#' || s->line[1] != '!')
        return NOT_EXECUTABLE;
    char *end = memchr(s->line, '\n', (size_t)n);
    if (!end)
        return NOT_EXECUTABLE; /* the line does not fit */
    *end = 0;
    char *p = s->line + 2;
    while (*p == ' ' || *p == '\t')
        p++;
    if (!*p)
        return NOT_EXECUTABLE;
    s->interp = p;
    while (*p && *p != ' ' && *p != '\t')
        p++;
    s->arg = 0;
    if (*p) {
        *p++ = 0;
        while (*p == ' ' || *p == '\t')
            p++;
        char *tail = p + strlen(p);
        while (tail > p && (tail[-1] == ' ' || tail[-1] == '\t' || tail[-1] == '\r'))
            *--tail = 0;
        if (*p)
            s->arg = p;
    }
    return SCRIPT;
}

static size_t count(char *const v[]) {
    size_t n = 0;
    while (v && v[n])
        n++;
    return n;
}

/* Where `path` really is. /bin and /usr/bin are /system/posix/bin: such a
 * directory exists for a program with the POSIX root alone, but `#!/bin/sh`
 * and execl("/bin/sh") are written for every one. */
static const char *program_path(const char *path, char buf[static PATH_MAX]) {
    const char *name = strncmp(path, "/bin/", 5) == 0 ? path + 5 : strncmp(path, "/usr/bin/", 9) == 0 ? path + 9 : 0;
    if (!name || strlen(name) >= PATH_MAX - sizeof POSIX_BIN || access(path, F_OK) == 0)
        return path;
    strcpy(stpcpy(buf, POSIX_BIN), name);
    return access(buf, F_OK) == 0 ? buf : path;
}

/* argv for running `path` with `first` (and `second`): first, second,
 * path, then the caller's argv past its argv[0]. */
static char **wrap_argv(const char *first, const char *second, const char *path, char *const argv[]) {
    size_t n = count(argv), at = 0;
    char **out = malloc((n + 4) * sizeof *out);
    if (!out)
        return 0;
    out[at++] = (char *)first;
    if (second)
        out[at++] = (char *)second;
    out[at++] = (char *)path;
    for (size_t i = 1; i < n; i++)
        out[at++] = argv[i];
    out[at] = 0;
    return out;
}

/* Runs `path`: a program directly, a script through its interpreter.
 * Returns only on failure (-1, errno). */
static int exec_image(const char *path, char *const argv[], char *const envp[]) {
    if (!path || !*path) {
        errno = ENOENT;
        return -1;
    }
    struct script s;
    char where[PATH_MAX], interp_where[PATH_MAX];
    path = program_path(path, where);
    switch (image_kind(path, &s)) {
    case NOT_EXECUTABLE:
        errno = ENOEXEC;
        return -1;
    case SCRIPT: {
        const char *interp = program_path(s.interp, interp_where);
        char **wrapped = wrap_argv(s.interp, s.arg, path, argv);
        if (!wrapped) {
            errno = ENOMEM;
            return -1;
        }
        /* The interpreter must be a program: a script interpreter is
         * ENOEXEC, as on Linux without binfmt chains. */
        struct script inner;
        enum kind k = image_kind(interp, &inner);
        if (k == SCRIPT || k == NOT_EXECUTABLE) {
            free(wrapped);
            errno = ENOEXEC;
            return -1;
        }
        if (posix_execve(interp, wrapped, envp) < 0)
            errno = posix_errno();
        free(wrapped);
        return -1;
    }
    case PROGRAM:
    case UNREADABLE:
        break;
    }
    if (posix_execve(path, argv, envp) < 0)
        errno = posix_errno();
    return -1;
}

/* -- the exec family ----------------------------------------------------- */

int execve(const char *path, char *const argv[], char *const envp[]) { return exec_image(path, argv, envp); }

int execv(const char *path, char *const argv[]) { return execve(path, argv, environ); }

/* `file` found along PATH (or taken as is with a `/`); ENOEXEC runs it
 * with the shell. */
int execvpe(const char *file, char *const argv[], char *const envp[]) {
    if (!file || !*file) {
        errno = ENOENT;
        return -1;
    }
    if (strchr(file, '/')) {
        exec_image(file, argv, envp);
        if (errno == ENOEXEC) {
            char **sh = wrap_argv("sh", 0, file, argv);
            if (sh) {
                exec_image(SHELL, sh, envp);
                free(sh);
            }
            errno = ENOEXEC;
        }
        return -1;
    }
    const char *path = getenv("PATH");
    if (!path)
        path = DEFAULT_PATH;
    size_t flen = strlen(file);
    if (flen > NAME_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int denied = 0;
    char buf[PATH_MAX];
    for (const char *p = path;; p++) {
        const char *end = strchr(p, ':');
        size_t dlen = end ? (size_t)(end - p) : strlen(p);
        if (dlen + 1 + flen < sizeof buf) {
            /* An empty entry is the working directory. */
            if (dlen) {
                memcpy(buf, p, dlen);
                buf[dlen] = '/';
                memcpy(buf + dlen + 1, file, flen + 1);
            } else {
                memcpy(buf, file, flen + 1);
            }
            exec_image(buf, argv, envp);
            switch (errno) {
            case EACCES:
                denied = 1;
                break;
            case ENOENT:
            case ENOTDIR:
            case ENAMETOOLONG:
                break;
            case ENOEXEC: {
                char **sh = wrap_argv("sh", 0, buf, argv);
                if (sh) {
                    exec_image(SHELL, sh, envp);
                    free(sh);
                }
                errno = ENOEXEC;
                return -1;
            }
            default:
                return -1;
            }
        }
        if (!end)
            break;
        p = end;
    }
    errno = denied ? EACCES : ENOENT;
    return -1;
}

int execvp(const char *file, char *const argv[]) { return execvpe(file, argv, environ); }

/* The list forms: `first` and the arguments after it, up to the NULL,
 * gathered into an argv (NULL-terminated, malloc'd). The va_list is left
 * just past the NULL, where execle's envp is. */
static char **gather(const char *first, va_list *ap) {
    size_t n = 0;
    if (first) {
        va_list cnt;
        va_copy(cnt, *ap);
        n = 1;
        while (va_arg(cnt, char *))
            n++;
        va_end(cnt);
    }
    if (n > ARGS_MAX) {
        errno = E2BIG;
        return 0;
    }
    char **out = malloc((n + 1) * sizeof *out);
    if (!out) {
        errno = ENOMEM;
        return 0;
    }
    out[0] = (char *)first;
    for (size_t i = 1; i <= n; i++)
        out[i] = va_arg(*ap, char *); /* the last one read is the NULL */
    out[n] = 0;
    return out;
}

static int failed(char **argv) {
    int e = errno;
    free(argv);
    errno = e;
    return -1;
}

int execl(const char *path, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    char **argv = gather(arg, &ap);
    va_end(ap);
    if (!argv)
        return -1;
    execve(path, argv, environ);
    return failed(argv);
}

int execle(const char *path, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    char **argv = gather(arg, &ap);
    char **envp = argv ? va_arg(ap, char **) : 0;
    va_end(ap);
    if (!argv)
        return -1;
    execve(path, argv, envp);
    return failed(argv);
}

int execlp(const char *file, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    char **argv = gather(arg, &ap);
    va_end(ap);
    if (!argv)
        return -1;
    execvp(file, argv);
    return failed(argv);
}

/* The file open on `fd`: a program is launched from the descriptor itself
 * (srv-exec checks and loads that very file); a script runs its
 * interpreter with the path the script was opened by. */
int fexecve(int fd, char *const argv[], char *const envp[]) {
    struct script s;
    off_t at = lseek(fd, 0, SEEK_CUR);
    if (at < 0)
        return -1; /* EBADF, or no file to read */
    ssize_t n = lseek(fd, 0, SEEK_SET) == 0 ? read(fd, s.line, sizeof s.line - 1) : -1;
    int e = errno;
    lseek(fd, at, SEEK_SET);
    if (n < 0) {
        errno = e;
        return -1;
    }
    s.line[n] = 0;
    if (n >= 4 && memcmp(s.line, "\x7f" "ELF", 4) == 0) {
        if (posix_fexecve(fd, argv, envp) < 0)
            errno = posix_errno();
        return -1;
    }
    if (n >= 2 && s.line[0] == '#' && s.line[1] == '!') {
        char path[PATH_MAX];
        if (posix_fd_origin(fd, path, sizeof path) < 0) {
            errno = posix_errno();
            return -1;
        }
        return execve(path, argv, envp);
    }
    errno = ENOEXEC;
    return -1;
}

/* -- posix_spawn --------------------------------------------------------- */

#define ALLOWED_FLAGS                                                                                               \
    (POSIX_SPAWN_RESETIDS | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK |              \
     POSIX_SPAWN_USEVFORK | POSIX_SPAWN_SETSID)

int posix_spawnattr_init(posix_spawnattr_t *attr) {
    *attr = (posix_spawnattr_t){0};
    return 0;
}
int posix_spawnattr_destroy(posix_spawnattr_t *attr) {
    (void)attr;
    return 0;
}
/* RESETIDS changes nothing (no image runs with other ids here), USEVFORK
 * is a hint. Process groups come with step C, scheduling is not here. */
int posix_spawnattr_setflags(posix_spawnattr_t *attr, short flags) {
    if ((unsigned short)flags & ~ALLOWED_FLAGS)
        return EINVAL;
    attr->__flags = flags;
    return 0;
}
int posix_spawnattr_getflags(const posix_spawnattr_t *restrict attr, short *restrict flags) {
    *flags = (short)attr->__flags;
    return 0;
}
int posix_spawnattr_setsigmask(posix_spawnattr_t *restrict attr, const sigset_t *restrict mask) {
    attr->__mask = *mask;
    return 0;
}
int posix_spawnattr_getsigmask(const posix_spawnattr_t *restrict attr, sigset_t *restrict mask) {
    *mask = attr->__mask;
    return 0;
}
int posix_spawnattr_setsigdefault(posix_spawnattr_t *restrict attr, const sigset_t *restrict set) {
    attr->__def = *set;
    return 0;
}
int posix_spawnattr_getsigdefault(const posix_spawnattr_t *restrict attr, sigset_t *restrict set) {
    *set = attr->__def;
    return 0;
}
int posix_spawnattr_setpgroup(posix_spawnattr_t *attr, pid_t pgroup) {
    attr->__pgrp = pgroup;
    return 0;
}
int posix_spawnattr_getpgroup(const posix_spawnattr_t *restrict attr, pid_t *restrict pgroup) {
    *pgroup = attr->__pgrp;
    return 0;
}

int posix_spawn_file_actions_init(posix_spawn_file_actions_t *fa) {
    *fa = (posix_spawn_file_actions_t){0};
    return 0;
}
int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *fa) {
    for (int i = 0; i < fa->__n; i++)
        free((char *)fa->__actions[i].path);
    free(fa->__actions);
    *fa = (posix_spawn_file_actions_t){0};
    return 0;
}
static int add_action(posix_spawn_file_actions_t *fa, struct __nomad_spawn_action a) {
    if (a.fd < 0 || a.fd >= sysconf(_SC_OPEN_MAX))
        return EBADF;
    if (fa->__n == fa->__cap) {
        int cap = fa->__cap ? fa->__cap * 2 : 4;
        struct __nomad_spawn_action *more = realloc(fa->__actions, (size_t)cap * sizeof *more);
        if (!more)
            return ENOMEM;
        fa->__actions = more;
        fa->__cap = cap;
    }
    fa->__actions[fa->__n++] = a;
    return 0;
}
int posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *restrict fa, int fd, const char *restrict path,
                                     int flags, mode_t mode) {
    char *copy = strdup(path);
    if (!copy)
        return ENOMEM;
    int e = add_action(fa, (struct __nomad_spawn_action){1, fd, flags, copy, (unsigned)mode});
    if (e)
        free(copy);
    return e;
}
int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *fa, int fd) {
    return add_action(fa, (struct __nomad_spawn_action){2, fd, 0, 0, 0});
}
int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *fa, int fd, int newfd) {
    if (newfd < 0 || newfd >= sysconf(_SC_OPEN_MAX))
        return EBADF;
    return add_action(fa, (struct __nomad_spawn_action){0, fd, newfd, 0, 0});
}

static int spawn_image(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                       const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    if (!path || !*path)
        return ENOENT;
    unsigned flags = 0, mask = 0, def = 0;
    int64_t pgroup = 0;
    if (attr) {
        if ((unsigned)attr->__flags & ~ALLOWED_FLAGS)
            return EINVAL;
        flags = (unsigned)attr->__flags &
                (POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSID);
        pgroup = attr->__pgrp;
        mask = (unsigned)attr->__mask;
        def = (unsigned)attr->__def;
    }
    struct script s;
    char **wrapped = 0;
    char where[PATH_MAX], interp_where[PATH_MAX];
    path = program_path(path, where);
    switch (image_kind(path, &s)) {
    case NOT_EXECUTABLE:
        return ENOEXEC;
    case SCRIPT:
        wrapped = wrap_argv(s.interp, s.arg, path, argv);
        if (!wrapped)
            return ENOMEM;
        path = program_path(s.interp, interp_where);
        argv = wrapped;
        break;
    case PROGRAM:
    case UNREADABLE:
        break;
    }
    int64_t kid = 0;
    int saved = errno;
    int r = posix_spawn_ex(&kid, path, argv, envp ? envp : environ, fa ? fa->__actions : 0,
                           fa ? (size_t)fa->__n : 0, flags, mask, def, pgroup);
    int e = r < 0 ? posix_errno() : 0;
    errno = saved;
    free(wrapped);
    if (!e && pid)
        *pid = (pid_t)kid;
    return r < 0 ? (e ? e : EINVAL) : 0;
}

int posix_spawn(pid_t *restrict pid, const char *restrict path, const posix_spawn_file_actions_t *fa,
                const posix_spawnattr_t *restrict attr, char *const argv[restrict], char *const envp[restrict]) {
    return spawn_image(pid, path, fa, attr, argv, envp);
}

int posix_spawnp(pid_t *restrict pid, const char *restrict file, const posix_spawn_file_actions_t *fa,
                 const posix_spawnattr_t *restrict attr, char *const argv[restrict], char *const envp[restrict]) {
    if (!file || !*file)
        return ENOENT;
    if (strchr(file, '/'))
        return spawn_image(pid, file, fa, attr, argv, envp);
    const char *path = getenv("PATH");
    if (!path)
        path = DEFAULT_PATH;
    size_t flen = strlen(file);
    if (flen > NAME_MAX)
        return ENAMETOOLONG;
    int last = ENOENT;
    char buf[PATH_MAX];
    for (const char *p = path;; p++) {
        const char *end = strchr(p, ':');
        size_t dlen = end ? (size_t)(end - p) : strlen(p);
        if (dlen + 1 + flen < sizeof buf) {
            if (dlen) {
                memcpy(buf, p, dlen);
                buf[dlen] = '/';
                memcpy(buf + dlen + 1, file, flen + 1);
            } else {
                memcpy(buf, file, flen + 1);
            }
            int e = spawn_image(pid, buf, fa, attr, argv, envp);
            if (e == ENOEXEC) {
                char **sh = wrap_argv("sh", 0, buf, argv);
                if (!sh)
                    return ENOMEM;
                e = spawn_image(pid, SHELL, fa, attr, sh, envp);
                free(sh);
                return e;
            }
            if (e != ENOENT && e != ENOTDIR && e != EACCES)
                return e;
            if (e == EACCES)
                last = EACCES;
        }
        if (!end)
            break;
        p = end;
    }
    return last;
}
