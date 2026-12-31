/* nsh core: the statement parser, paths and the builtins. */
#include "nsh.h"

#include <nomad/pad.h>

#include <stdlib.h>
#include <string.h>

/* --- Parser ---------------------------------------------------------- */

static bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r';
}

static bool is_end(char c) {
    return c == 0 || c == ';' || c == '\n' || c == '&';
}

enum nsh_parse_status nsh_parse(const char **line, const char *home, char *buf, size_t bufsz, struct nsh_pipeline *out) {
    const char *p = *line;
    size_t used = 0;
    enum nsh_parse_status st = NSH_PARSE_OK;
    out->stages = 0;
    out->background = false;
    struct nsh_cmd *cmd = nullptr;
    bool want_stage = false; /* a '|' was seen: a command must follow */

    for (;;) {
        while (is_space(*p))
            p++;
        if (*p == '#') {
            while (*p && *p != '\n')
                p++;
        }
        if (is_end(*p))
            break;
        if (*p == '|') {
            if (!cmd || cmd->argc == 0) {
                st = NSH_PARSE_EMPTY_STAGE;
                goto skip;
            }
            cmd = nullptr;
            want_stage = true;
            p++;
            continue;
        }
        if (!cmd) {
            if (out->stages == NSH_MAX_STAGES) {
                st = NSH_PARSE_TOO_MANY;
                goto skip;
            }
            cmd = &out->cmd[out->stages++];
            cmd->argc = 0;
            cmd->argv[0] = nullptr;
            want_stage = false;
        }
        if (cmd->argc == NSH_MAX_ARGS) {
            st = NSH_PARSE_TOO_MANY;
            goto skip;
        }
        /* One word. */
        char *word = buf + used;
        if (home && *p == '~' && (p[1] == '/' || p[1] == '|' || is_space(p[1]) || is_end(p[1]))) {
            size_t n = strlen(home);
            if (n >= bufsz - used) {
                st = NSH_PARSE_TOO_LONG;
                goto skip;
            }
            memcpy(buf + used, home, n);
            used += n;
            p++;
        }
        for (;;) {
            char c = *p;
            char lit;
            if (c == '\'') {
                p++;
                while (*p && *p != '\'') {
                    if (used + 1 >= bufsz) {
                        st = NSH_PARSE_TOO_LONG;
                        goto skip;
                    }
                    buf[used++] = *p++;
                }
                if (!*p) {
                    st = NSH_PARSE_QUOTE;
                    goto skip;
                }
                p++;
                continue;
            }
            if (c == '"') {
                p++;
                while (*p && *p != '"') {
                    if (*p == '\\' && (p[1] == '"' || p[1] == '\\'))
                        p++;
                    if (used + 1 >= bufsz) {
                        st = NSH_PARSE_TOO_LONG;
                        goto skip;
                    }
                    buf[used++] = *p++;
                }
                if (!*p) {
                    st = NSH_PARSE_QUOTE;
                    goto skip;
                }
                p++;
                continue;
            }
            if (c == '\\' && p[1]) {
                lit = p[1];
                p += 2;
            } else if (c == 0 || is_space(c) || c == '|' || c == ';' || c == '\n' || c == '&') {
                break;
            } else {
                lit = c;
                p++;
            }
            if (used + 1 >= bufsz) {
                st = NSH_PARSE_TOO_LONG;
                goto skip;
            }
            buf[used++] = lit;
        }
        if (used >= bufsz) {
            st = NSH_PARSE_TOO_LONG;
            goto skip;
        }
        buf[used++] = 0;
        cmd->argv[cmd->argc++] = word;
        cmd->argv[cmd->argc] = nullptr;
    }
    if (want_stage) {
        st = NSH_PARSE_EMPTY_STAGE;
        goto skip;
    }
    /* "cmd &": the statement runs as a background job. */
    out->background = *p == '&';
    if (*p)
        p++;
    *line = p;
    return NSH_PARSE_OK;

skip:
    /* A broken statement is dropped whole: the rest up to its end. A
     * quote left open runs to the end of the line. */
    if (st == NSH_PARSE_QUOTE) {
        while (*p)
            p++;
    } else {
        while (!is_end(*p))
            p++;
        if (*p)
            p++;
    }
    *line = p;
    out->stages = 0;
    return st;
}

const char *nsh_parse_message(enum nsh_parse_status st) {
    switch (st) {
    case NSH_PARSE_OK:
        return "ok";
    case NSH_PARSE_QUOTE:
        return "unterminated quote";
    case NSH_PARSE_TOO_MANY:
        return "too many words or stages";
    case NSH_PARSE_EMPTY_STAGE:
        return "empty command in a pipeline";
    case NSH_PARSE_TOO_LONG:
        return "line too long";
    }
    return "parse error";
}

/* --- Paths ----------------------------------------------------------- */

int nsh_path_join(const char *wd, const char *arg, char *out, size_t n) {
    if (n < 2)
        return -1;
    size_t len = 0;
    out[len++] = '/';
    out[len] = 0;
    for (int pass = (arg[0] == '/') ? 1 : 0; pass < 2; pass++) {
        const char *p = pass == 0 ? wd : arg;
        while (*p) {
            while (*p == '/')
                p++;
            const char *seg = p;
            while (*p && *p != '/')
                p++;
            size_t k = (size_t)(p - seg);
            if (k == 0 || (k == 1 && seg[0] == '.'))
                continue;
            if (k == 2 && seg[0] == '.' && seg[1] == '.') {
                while (len > 1 && out[len - 1] != '/')
                    len--;
                if (len > 1)
                    len--;
                out[len] = 0;
                continue;
            }
            size_t need = (len > 1 ? 1 : 0) + k;
            if (len + need + 1 > n)
                return -1;
            if (len > 1)
                out[len++] = '/';
            memcpy(out + len, seg, k);
            len += k;
            out[len] = 0;
        }
    }
    return 0;
}

/* --- Builtins -------------------------------------------------------- */

struct builtin {
    const char *name;
    const char *help;
    int (*fn)(struct nsh *sh, int argc, char *const *argv);
};

static int b_help(struct nsh *sh, int argc, char *const *argv);

static int b_args(struct nsh *sh, int argc, char *const *argv) {
    for (int i = 1; i < argc; i++)
        pad_text(sh->out, PAD_NORMAL, "%s", argv[i]);
    return 0;
}

static int b_wd(struct nsh *sh, int argc, char *const *argv) {
    if (argc == 1) {
        pad_text(sh->out, PAD_NORMAL, "%s", sh->wd);
        return 0;
    }
    if (argc > 2) {
        pad_text(sh->out, PAD_ERROR, "wd: one path at most");
        return 2;
    }
    char next[NSH_PATH_MAX];
    if (nsh_path_join(sh->wd, argv[1], next, sizeof next) != 0) {
        pad_text(sh->out, PAD_ERROR, "wd: path too long");
        return 1;
    }
    if (sh->ops.is_dir && !sh->ops.is_dir(sh->ops.ctx, next)) {
        pad_text(sh->out, PAD_ERROR, "wd: %s: not a directory", argv[1]);
        return 1;
    }
    memcpy(sh->wd, next, strlen(next) + 1);
    return 0;
}

static int b_exit(struct nsh *sh, int argc, char *const *argv) {
    (void)argc, (void)argv;
    sh->exit_requested = true;
    return 0;
}

/* kill: by pid, as tasks lists them; only programs this shell started. */
static int b_kill(struct nsh *sh, int argc, char *const *argv) {
    if (argc < 2) {
        pad_text(sh->out, PAD_ERROR, "usage: kill pid...");
        return 2;
    }
    if (!sh->ops.kill) {
        pad_text(sh->out, PAD_ERROR, "kill: not available here");
        return 1;
    }
    int status = 0;
    for (int i = 1; i < argc; i++) {
        char *end;
        long pid = strtol(argv[i], &end, 10);
        if (argv[i][0] == 0 || *end != 0 || pid <= 0) {
            pad_text(sh->out, PAD_ERROR, "kill: %s: not a pid", argv[i]);
            status = 2;
        } else if (sh->ops.kill(sh->ops.ctx, pid) != 0) {
            pad_text(sh->out, PAD_ERROR, "kill: %ld: no program of this shell", pid);
            status = 1;
        }
    }
    return status;
}

/* The signals sigp names (the numbers the process manager speaks). */
static const struct {
    const char *name;
    int number;
} SIGNALS[] = {
    {"HUP", 1}, {"INT", 2}, {"QUIT", 3}, {"KILL", 9}, {"USR1", 10},
    {"USR2", 12}, {"TERM", 15}, {"CONT", 18}, {"STOP", 19},
};

/* "9", "KILL" or "SIGKILL" -> the number (0 is the existence probe),
 * or -1. */
static int signal_number(const char *s) {
    if (s[0] >= '0' && s[0] <= '9') {
        char *end;
        long v = strtol(s, &end, 10);
        return *end == 0 && v >= 0 && v <= 127 ? (int)v : -1;
    }
    if (strncmp(s, "SIG", 3) == 0)
        s += 3;
    for (size_t i = 0; i < sizeof SIGNALS / sizeof SIGNALS[0]; i++)
        if (strcmp(s, SIGNALS[i].name) == 0)
            return SIGNALS[i].number;
    return -1;
}

/* sigp: send a signal to programs this shell started. A program only
 * sees the ones its runtime delivers (a POSIX-box program at its poll
 * points); KILL stops any of them, 0 only checks that it still runs. */
static int b_sigp(struct nsh *sh, int argc, char *const *argv) {
    if (argc < 3) {
        pad_text(sh->out, PAD_ERROR, "usage: sigp SIGNAL pid... (a number or HUP INT QUIT KILL USR1 USR2 TERM CONT STOP)");
        return 2;
    }
    if (!sh->ops.signal) {
        pad_text(sh->out, PAD_ERROR, "sigp: not available here");
        return 1;
    }
    int sig = signal_number(argv[1]);
    if (sig < 0) {
        pad_text(sh->out, PAD_ERROR, "sigp: %s: not a signal", argv[1]);
        return 2;
    }
    int status = 0;
    for (int i = 2; i < argc; i++) {
        char *end;
        long pid = strtol(argv[i], &end, 10);
        if (argv[i][0] == 0 || *end != 0 || pid <= 0) {
            pad_text(sh->out, PAD_ERROR, "sigp: %s: not a pid", argv[i]);
            status = 2;
        } else if (sh->ops.signal(sh->ops.ctx, pid, sig) != 0) {
            pad_text(sh->out, PAD_ERROR, "sigp: %ld: no program of this shell", pid);
            status = 1;
        }
    }
    return status;
}

/* path: the command search list.
 *   path              show it, one directory per line, in search order
 *   path add DIR...   append (a directory already listed stays put)
 *   path try DIR...   the same, without a word about one that is not there
 *   path first DIR    put DIR at the front (moved if listed)
 *   path del DIR...   remove
 *   path set DIR...   replace the whole list
 * DIR is taken from the working directory like wd's argument and must
 * be a directory. */
static int path_index(const struct nsh *sh, const char *dir) {
    for (int i = 0; i < sh->path_n; i++)
        if (strcmp(sh->path[i], dir) == 0)
            return i;
    return -1;
}

static void path_remove(struct nsh *sh, int i) {
    memmove(sh->path[i], sh->path[i + 1], (size_t)(sh->path_n - i - 1) * sizeof sh->path[0]);
    sh->path_n--;
}

static int path_dir(struct nsh *sh, const char *arg, char *out) {
    if (nsh_path_join(sh->wd, arg, out, NSH_PATH_MAX) != 0) {
        pad_text(sh->out, PAD_ERROR, "path: %s: too long", arg);
        return -1;
    }
    if (sh->ops.is_dir && !sh->ops.is_dir(sh->ops.ctx, out)) {
        pad_text(sh->out, PAD_ERROR, "path: %s: not a directory", arg);
        return -1;
    }
    return 0;
}

static int path_insert(struct nsh *sh, int at, const char *dir) {
    if (sh->path_n == NSH_PATH_DIRS) {
        pad_text(sh->out, PAD_ERROR, "path: at most %d directories", NSH_PATH_DIRS);
        return -1;
    }
    memmove(sh->path[at + 1], sh->path[at], (size_t)(sh->path_n - at) * sizeof sh->path[0]);
    memcpy(sh->path[at], dir, strlen(dir) + 1);
    sh->path_n++;
    return 0;
}

static int b_path(struct nsh *sh, int argc, char *const *argv) {
    if (argc == 1) {
        for (int i = 0; i < sh->path_n; i++)
            pad_text(sh->out, PAD_NORMAL, "%s", sh->path[i]);
        return 0;
    }
    const char *op = argv[1];
    char dir[NSH_PATH_MAX];
    if (strcmp(op, "set") == 0) {
        /* Check every directory before the list changes. */
        char next[NSH_PATH_DIRS][NSH_PATH_MAX];
        int n = 0;
        for (int i = 2; i < argc; i++) {
            if (path_dir(sh, argv[i], dir) != 0)
                return 1;
            bool dup = false;
            for (int j = 0; j < n; j++)
                dup |= strcmp(next[j], dir) == 0;
            if (dup)
                continue;
            if (n == NSH_PATH_DIRS) {
                pad_text(sh->out, PAD_ERROR, "path: at most %d directories", NSH_PATH_DIRS);
                return 1;
            }
            memcpy(next[n++], dir, strlen(dir) + 1);
        }
        memcpy(sh->path, next, (size_t)n * sizeof next[0]);
        sh->path_n = n;
        return 0;
    }
    if (argc < 3) {
        pad_text(sh->out, PAD_ERROR, "usage: path [add|try|first|del|set] dir...");
        return 2;
    }
    bool try = strcmp(op, "try") == 0;
    if (try || strcmp(op, "add") == 0) {
        for (int i = 2; i < argc; i++) {
            if (try && (nsh_path_join(sh->wd, argv[i], dir, sizeof dir) != 0 ||
                        (sh->ops.is_dir && !sh->ops.is_dir(sh->ops.ctx, dir))))
                continue;
            if (path_dir(sh, argv[i], dir) != 0)
                return 1;
            if (path_index(sh, dir) < 0 && path_insert(sh, sh->path_n, dir) != 0)
                return 1;
        }
        return 0;
    }
    if (strcmp(op, "first") == 0) {
        if (argc != 3) {
            pad_text(sh->out, PAD_ERROR, "usage: path first dir");
            return 2;
        }
        if (path_dir(sh, argv[2], dir) != 0)
            return 1;
        int at = path_index(sh, dir);
        if (at >= 0)
            path_remove(sh, at);
        return path_insert(sh, 0, dir) == 0 ? 0 : 1;
    }
    if (strcmp(op, "del") == 0) {
        int status = 0;
        for (int i = 2; i < argc; i++) {
            /* No directory check: a vanished directory must be removable. */
            int at = nsh_path_join(sh->wd, argv[i], dir, sizeof dir) == 0 ? path_index(sh, dir) : -1;
            if (at < 0) {
                pad_text(sh->out, PAD_ERROR, "path: %s: not in the list", argv[i]);
                status = 1;
                continue;
            }
            path_remove(sh, at);
        }
        return status;
    }
    pad_text(sh->out, PAD_ERROR, "path: %s: unknown; use add, try, first, del or set", op);
    return 2;
}

int nsh_resolve(const struct nsh *sh, const char *name, char *out, size_t n) {
    if (!name[0])
        return -1;
    if (strchr(name, '/'))
        return nsh_path_join(sh->wd, name, out, n);
    if (!sh->ops.is_file)
        return -1;
    for (int i = 0; i < sh->path_n; i++) {
        const char *dir = sh->path[i];
        size_t dl = strlen(dir), nl = strlen(name);
        size_t sep = (dl > 0 && dir[dl - 1] == '/') ? 0 : 1;
        if (dl + sep + nl + 1 > n)
            continue;
        memcpy(out, dir, dl);
        if (sep)
            out[dl] = '/';
        memcpy(out + dl + sep, name, nl + 1);
        if (sh->ops.is_file(sh->ops.ctx, out))
            return 0;
    }
    return -1;
}

int nsh_path_env(const struct nsh *sh, char *out, size_t n) {
    size_t len = 0;
    const char *head = "PATH=";
    if (n < 6)
        return -1;
    memcpy(out, head, 5);
    len = 5;
    for (int i = 0; i < sh->path_n; i++) {
        size_t dl = strlen(sh->path[i]);
        if (len + (i ? 1 : 0) + dl + 1 > n)
            return -1;
        if (i)
            out[len++] = ':';
        memcpy(out + len, sh->path[i], dl);
        len += dl;
    }
    out[len] = 0;
    return 0;
}

/* --- The session environment ---------------------------------------- */

static bool env_name_ok(const char *name, size_t len) {
    if (len == 0)
        return false;
    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
        if (!alpha && !(i > 0 && c >= '0' && c <= '9'))
            return false;
    }
    return true;
}

static bool env_reserved(const char *name, size_t len) {
    return (len == 4 && !memcmp(name, "PATH", 4)) || (len == 3 && !memcmp(name, "PWD", 3));
}

static int env_find(const struct nsh *sh, const char *name, size_t len) {
    for (int i = 0; i < sh->env_n; i++)
        if (!strncmp(sh->env[i], name, len) && sh->env[i][len] == '=')
            return i;
    return -1;
}

int nsh_env_set(struct nsh *sh, const char *name, const char *value) {
    size_t nl = strlen(name), vl = strlen(value);
    if (!env_name_ok(name, nl) || env_reserved(name, nl) || nl + 1 + vl + 1 > NSH_ENV_LEN)
        return -1;
    int at = env_find(sh, name, nl);
    if (at < 0) {
        if (sh->env_n == NSH_ENV_MAX)
            return -1;
        at = sh->env_n++;
    }
    memcpy(sh->env[at], name, nl);
    sh->env[at][nl] = '=';
    memcpy(sh->env[at] + nl + 1, value, vl + 1);
    return 0;
}

const char *nsh_env_get(const struct nsh *sh, const char *name) {
    size_t nl = strlen(name);
    int at = env_find(sh, name, nl);
    return at < 0 ? nullptr : sh->env[at] + nl + 1;
}

/* env: the session environment the started programs get.
 *   env                  show it (PATH and PWD come from path and wd)
 *   env NAME=value...    set
 *   env del NAME...      remove */
static int b_env(struct nsh *sh, int argc, char *const *argv) {
    if (argc == 1) {
        if (sh->env_n == 0)
            return 0;
        if (pad_table_begin(sh->out, 2, (const char *[]){"NAME", "VALUE"}) != 0)
            return 1;
        for (int i = 0; i < sh->env_n; i++) {
            char name[NSH_ENV_LEN];
            const char *eq = strchr(sh->env[i], '=');
            size_t nl = (size_t)(eq - sh->env[i]);
            memcpy(name, sh->env[i], nl);
            name[nl] = 0;
            pad_table_row(sh->out, (const char *[]){name, eq + 1});
        }
        pad_table_end(sh->out);
        return 0;
    }
    if (!strcmp(argv[1], "del")) {
        if (argc < 3) {
            pad_text(sh->out, PAD_ERROR, "usage: env del NAME...");
            return 2;
        }
        int status = 0;
        for (int i = 2; i < argc; i++) {
            int at = env_find(sh, argv[i], strlen(argv[i]));
            if (at < 0) {
                pad_text(sh->out, PAD_ERROR, "env: %s: not set", argv[i]);
                status = 1;
                continue;
            }
            memmove(sh->env[at], sh->env[at + 1], (size_t)(sh->env_n - at - 1) * sizeof sh->env[0]);
            sh->env_n--;
        }
        return status;
    }
    for (int i = 1; i < argc; i++) {
        const char *eq = strchr(argv[i], '=');
        if (!eq) {
            pad_text(sh->out, PAD_ERROR, "usage: env NAME=value... | env del NAME...");
            return 2;
        }
        size_t nl = (size_t)(eq - argv[i]);
        char name[NSH_ENV_LEN];
        if (nl >= sizeof name || !env_name_ok(argv[i], nl)) {
            pad_text(sh->out, PAD_ERROR, "env: %.*s: not a name", (int)(nl < 64 ? nl : 64), argv[i]);
            return 2;
        }
        memcpy(name, argv[i], nl);
        name[nl] = 0;
        if (env_reserved(name, nl)) {
            pad_text(sh->out, PAD_ERROR, "env: %s is set by %s", name, nl == 4 ? "path" : "wd");
            return 2;
        }
        if (nsh_env_set(sh, name, eq + 1) != 0) {
            pad_text(sh->out, PAD_ERROR, "env: %s: too long or too many variables", name);
            return 1;
        }
    }
    return 0;
}

/* --- Scripts --------------------------------------------------------- */

int nsh_source(struct nsh *sh, const char *path, bool missing_ok) {
    if (!sh->ops.read_text) {
        if (!missing_ok)
            pad_text(sh->out, PAD_ERROR, "source: not available here");
        return missing_ok ? 0 : 1;
    }
    if (sh->source_depth >= NSH_SOURCE_DEPTH) {
        pad_text(sh->out, PAD_ERROR, "source: %s: nested too deep", path);
        return 1;
    }
    char *text = malloc(NSH_SCRIPT_MAX);
    if (!text)
        return 1;
    long n = sh->ops.read_text(sh->ops.ctx, path, text, NSH_SCRIPT_MAX);
    if (n < 0) {
        free(text);
        if (missing_ok)
            return 0;
        pad_text(sh->out, PAD_ERROR, "source: %s: cannot read", path);
        return 1;
    }
    text[n] = 0;
    bool was_exit = sh->exit_requested;
    sh->source_depth++;
    int st = nsh_line(sh, text);
    sh->source_depth--;
    sh->exit_requested = was_exit; /* exit ends the script only */
    free(text);
    return st;
}

static int b_source(struct nsh *sh, int argc, char *const *argv) {
    if (argc != 2) {
        pad_text(sh->out, PAD_ERROR, "usage: source FILE");
        return 2;
    }
    char path[NSH_PATH_MAX];
    if (nsh_path_join(sh->wd, argv[1], path, sizeof path) != 0) {
        pad_text(sh->out, PAD_ERROR, "source: path too long");
        return 1;
    }
    return nsh_source(sh, path, false);
}

static int mount_command(struct nsh *sh, int argc, char *const *argv, bool bind) {
    const char *command = bind ? "mount" : "umount";
    if (argc != (bind ? 3 : 2)) {
        pad_text(sh->out, PAD_ERROR, "usage: %s", bind ? "mount SOURCE TARGET" : "umount TARGET");
        return 2;
    }
    if (!sh->ops.bind_mount) {
        pad_text(sh->out, PAD_ERROR, "%s: namespace operation unavailable", command);
        return 1;
    }
    char source[NSH_PATH_MAX], target[NSH_PATH_MAX];
    if ((bind && nsh_path_join(sh->wd, argv[1], source, sizeof source) != 0) ||
        nsh_path_join(sh->wd, argv[argc - 1], target, sizeof target) != 0) {
        pad_text(sh->out, PAD_ERROR, "%s: path too long", command);
        return 1;
    }
    int status = sh->ops.bind_mount(sh->ops.ctx, bind ? source : nullptr, target);
    if (status != 0)
        pad_text(sh->out, PAD_ERROR, "%s: %s: %s", command, target, strerror(status));
    return status != 0;
}

static int b_mount(struct nsh *sh, int argc, char *const *argv) {
    return mount_command(sh, argc, argv, true);
}

static int b_umount(struct nsh *sh, int argc, char *const *argv) {
    return mount_command(sh, argc, argv, false);
}

static int job_builtin(struct nsh *sh, int verb, int argc, char *const *argv) {
    if (!sh->ops.job) {
        pad_text(sh->out, PAD_ERROR, "nsh: %s: no jobs here", argv[0]);
        return 1;
    }
    return sh->ops.job(sh->ops.ctx, verb, argc > 1 ? argv[1] : nullptr);
}
static int b_jobs(struct nsh *sh, int argc, char *const *argv) {
    return job_builtin(sh, NSH_JOB_LIST, argc, argv);
}
static int b_fg(struct nsh *sh, int argc, char *const *argv) {
    return job_builtin(sh, NSH_JOB_FRONT, argc, argv);
}
static int b_bg(struct nsh *sh, int argc, char *const *argv) {
    return job_builtin(sh, NSH_JOB_BACK, argc, argv);
}

static const struct builtin BUILTINS[] = {
    {"args", "print each argument on its own line", b_args},
    {"bg", "let a stopped job run in the background (bg %n)", b_bg},
    {"env", "show or change the session environment", b_env},
    {"exit", "end the session", b_exit},
    {"fg", "bring a job to the front (fg %n)", b_fg},
    {"help", "list the builtins", b_help},
    {"jobs", "list this shell's jobs", b_jobs},
    {"kill", "stop programs this shell started (pids from tasks)", b_kill},
    {"mount", "bind an existing directory in this session", b_mount},
    {"path", "show or change where commands are looked up", b_path},
    {"sigp", "send a signal to programs this shell started", b_sigp},
    {"source", "run the commands of a script file", b_source},
    {"umount", "remove a directory binding in this session", b_umount},
    {"wd", "show or set the working directory", b_wd},
};

static int b_help(struct nsh *sh, int argc, char *const *argv) {
    (void)argc, (void)argv;
    if (pad_table_begin(sh->out, 2, (const char *[]){"COMMAND", "WHAT IT DOES"}) != 0)
        return 1;
    for (size_t i = 0; i < sizeof BUILTINS / sizeof BUILTINS[0]; i++)
        pad_table_row(sh->out, (const char *[]){BUILTINS[i].name, BUILTINS[i].help});
    pad_table_end(sh->out);
    return 0;
}

static const struct builtin *find_builtin(const char *name) {
    for (size_t i = 0; i < sizeof BUILTINS / sizeof BUILTINS[0]; i++)
        if (strcmp(BUILTINS[i].name, name) == 0)
            return &BUILTINS[i];
    return nullptr;
}

void nsh_init(struct nsh *sh, struct pad *out, struct nsh_ops ops) {
    *sh = (struct nsh){.out = out, .ops = ops};
    sh->wd[0] = '/';
    memcpy(sh->path[0], NSH_PATH_DEFAULT, sizeof NSH_PATH_DEFAULT);
    sh->path_n = 1;
}

static int run_pipeline(struct nsh *sh, const struct nsh_pipeline *pl) {
    for (int i = 0; i < pl->stages; i++) {
        const struct builtin *b = find_builtin(pl->cmd[i].argv[0]);
        if (b && pl->stages > 1) {
            pad_text(sh->out, PAD_ERROR, "nsh: %s: a builtin cannot be part of a pipeline", b->name);
            return 2;
        }
        if (b)
            return b->fn(sh, pl->cmd[i].argc, pl->cmd[i].argv);
    }
    int st = sh->ops.run ? sh->ops.run(sh->ops.ctx, sh, pl) : -1;
    if (st == -1) {
        pad_text(sh->out, PAD_ERROR, "nsh: %s: not found", pl->cmd[0].argv[0]);
        return 127;
    }
    return st;
}

int nsh_line(struct nsh *sh, const char *line) {
    char buf[NSH_LINE_MAX];
    struct nsh_pipeline pl;
    const char *p = line;
    while (*p && !sh->exit_requested) {
        enum nsh_parse_status st = nsh_parse(&p, nsh_env_get(sh, "HOME"), buf, sizeof buf, &pl);
        if (st != NSH_PARSE_OK) {
            pad_text(sh->out, PAD_ERROR, "nsh: %s", nsh_parse_message(st));
            sh->status = 2;
            continue;
        }
        if (pl.stages == 0)
            continue;
        sh->status = run_pipeline(sh, &pl);
    }
    return sh->status;
}
