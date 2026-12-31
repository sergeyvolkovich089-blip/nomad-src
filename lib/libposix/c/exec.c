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
 * argument, which is in `line`. */
struct script {
    char line[256];
    char interp[256 + sizeof POSIX_BIN];
    char *arg;
};

/* Where `path` really is, in `buf` if elsewhere. /bin and /usr/bin are
 * /system/posix/bin: such a directory exists for a program with the POSIX
 * root alone, but `#!/bin/sh` and execl("/bin/sh") are written for every one. */
static const char *program_path(const char *path, char *buf, size_t size) {
    const char *name = strncmp(path, "/bin/", 5) == 0 ? path + 5 : strncmp(path, "/usr/bin/", 9) == 0 ? path + 9 : 0;
    if (!name || strlen(name) + sizeof POSIX_BIN > size || access(path, F_OK) == 0)
        return path;
    strcpy(stpcpy(buf, POSIX_BIN), name);
    return access(buf, F_OK) == 0 ? buf : path;
}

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
    char *name = s->line + 2 + strspn(s->line + 2, " \t"), *p = name + strcspn(name, " \t\r");
    if (p == name)
        return NOT_EXECUTABLE;
    s->arg = 0;
    if (*p) {
        *p++ = 0;
        p += strspn(p, " \t\r");
        char *tail = p + strlen(p);
        while (tail > p && strchr(" \t\r", tail[-1]))
            *--tail = 0;
        if (*p)
            s->arg = p;
    }
    if (program_path(name, s->interp, sizeof s->interp) == name)
        strcpy(s->interp, name);
    return SCRIPT;
}

static size_t count(char *const v[]) {
    size_t n = 0;
    while (v && v[n])
        n++;
    return n;
}

/* An interpreter may be a script itself (/bin/sh is one here), so deep. */
#define SCRIPTS_MAX 4

/* What really runs for a path: a program and its arguments. */
struct program {
    const char *path;
    char **argv;
    char where[PATH_MAX];
    struct script lines[SCRIPTS_MAX + 1];
    char *words[];
};

/* 0 and a `program` to free, or an errno. */
static int find_program(const char *path, char *const argv[], struct program **out) {
    size_t n = count(argv);
    struct program *p = malloc(sizeof *p + (2 * SCRIPTS_MAX + n + 2) * sizeof *p->words);
    if (!p)
        return ENOMEM;
    p->path = program_path(path, p->where, sizeof p->where);
    p->argv = p->words + 2 * SCRIPTS_MAX; /* room for an interpreter and its argument each time */
    p->argv[0] = p->argv[n] = p->argv[n + 1] = 0;
    for (size_t i = 0; i < n; i++)
        p->argv[i] = argv[i];
    for (int deep = 0;; deep++) {
        struct script *s = &p->lines[deep];
        enum kind kind = image_kind(p->path, s);
        if (kind == PROGRAM || kind == UNREADABLE) {
            *out = p;
            return 0;
        }
        if (kind == NOT_EXECUTABLE || deep == SCRIPTS_MAX) {
            free(p);
            return kind == SCRIPT ? ELOOP : ENOEXEC;
        }
        p->argv[0] = (char *)p->path;
        if (s->arg)
            *--p->argv = s->arg;
        *--p->argv = s->interp;
        p->path = s->interp;
    }
}

/* Runs `path`: a program directly, a script through its interpreter.
 * Returns only on failure (-1, errno). */
static int exec_image(const char *path, char *const argv[], char *const envp[]) {
    if (!path || !*path) {
        errno = ENOENT;
        return -1;
    }
    struct program *program;
    int e = find_program(path, argv, &program);
    if (!e) {
        if (posix_execve(program->path, program->argv, envp) < 0)
            e = posix_errno();
        free(program);
    }
    errno = e;
    return -1;
}

/* -- the exec family ----------------------------------------------------- */

/* argv for the shell to run the file `path` that says nothing about itself. */
static char **shell_argv(const char *path, char *const argv[]) {
    size_t n = count(argv);
    char **out = malloc((n + 3) * sizeof *out);
    if (!out)
        return 0;
    out[0] = (char *)"sh";
    out[1] = (char *)path;
    out[2] = 0;
    for (size_t i = 1; i <= n; i++)
        out[i + 1] = argv[i];
    return out;
}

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
            char **sh = shell_argv(file, argv);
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
                char **sh = shell_argv(buf, argv);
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
    int saved = errno;
    struct program *program;
    int e = find_program(path, argv, &program);
    if (e) {
        errno = saved;
        return e;
    }
    int64_t kid = 0;
    if (posix_spawn_ex(&kid, program->path, program->argv, envp ? envp : environ, fa ? fa->__actions : 0,
                       fa ? (size_t)fa->__n : 0, flags, mask, def, pgroup) < 0)
        e = (e = posix_errno()) ? e : EINVAL;
    else if (pid)
        *pid = (pid_t)kid;
    errno = saved;
    free(program);
    return e;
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
                char **sh = shell_argv(buf, argv);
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
