/* nsh core: the statement parser, paths and the builtins. */
#include "nsh.h"

#include <nomad/pad.h>

#include <string.h>

/* --- Parser ---------------------------------------------------------- */

static bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r';
}

static bool is_end(char c) {
    return c == 0 || c == ';' || c == '\n';
}

enum nsh_parse_status nsh_parse(const char **line, char *buf, size_t bufsz, struct nsh_pipeline *out) {
    const char *p = *line;
    size_t used = 0;
    enum nsh_parse_status st = NSH_PARSE_OK;
    out->stages = 0;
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
            } else if (c == 0 || is_space(c) || c == '|' || c == ';' || c == '\n') {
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

static const struct builtin BUILTINS[] = {
    {"args", "print each argument on its own line", b_args},
    {"exit", "end the session", b_exit},
    {"help", "list the builtins", b_help},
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
        enum nsh_parse_status st = nsh_parse(&p, buf, sizeof buf, &pl);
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
