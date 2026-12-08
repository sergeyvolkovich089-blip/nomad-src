/* nsh: the nomad shell, C core (the first step; Lua comes after).
 *
 * A line is statements separated by ';' or newlines; a statement is a
 * pipeline of commands separated by '|'. Words split on spaces and
 * tabs. Quoting: '...' is literal, "..." takes \" and \\, a backslash
 * outside quotes takes the next character as is. '#' at the start of a
 * word comments out the rest of the line. There are no variables, no
 * globbing and no redirection: values will be objects (capabilities)
 * once the Lua layer arrives, not text substituted into words.
 *
 * Builtins (help, args, wd, exit) run in the shell. Any other command
 * goes to nsh_ops.run, which the target composition implements over
 * srv-exec with explicitly passed capabilities. Output goes through a
 * pad (nomad/pad.h): records, not bytes. */
#ifndef NSH_H
#define NSH_H

#include <stddef.h>

struct pad;

#define NSH_MAX_ARGS 64
#define NSH_MAX_STAGES 16
#define NSH_PATH_MAX 256
#define NSH_LINE_MAX 1024
#define NSH_PROMPT "$ "

struct nsh_cmd {
    int argc;
    char *argv[NSH_MAX_ARGS + 1]; /* argv[argc] == NULL */
};

struct nsh_pipeline {
    int stages; /* 0: an empty statement */
    struct nsh_cmd cmd[NSH_MAX_STAGES];
};

enum nsh_parse_status {
    NSH_PARSE_OK,
    NSH_PARSE_QUOTE,       /* a quote is not closed */
    NSH_PARSE_TOO_MANY,    /* too many words or stages */
    NSH_PARSE_EMPTY_STAGE, /* "a | | b", "| a", "a |" */
    NSH_PARSE_TOO_LONG,    /* the words do not fit the buffer */
};

/* Parses one statement from *line: words are copied into buf (bufsz
 * bytes), argv points into it. *line advances past the statement and
 * its ';' or newline; at the end it points at the NUL. */
enum nsh_parse_status nsh_parse(const char **line, char *buf, size_t bufsz, struct nsh_pipeline *out);

const char *nsh_parse_message(enum nsh_parse_status st);

/* Joins `arg` to the working directory `wd` and normalizes ".", ".."
 * and repeated '/'. An absolute arg ignores wd. Returns 0, or -1 when
 * the result does not fit n bytes. ".." at the root stays at the root. */
int nsh_path_join(const char *wd, const char *arg, char *out, size_t n);

struct nsh;

struct nsh_ops {
    /* Runs an external pipeline; returns its status, or -1 if the
     * first command was not found (the shell reports it). May be NULL:
     * then only builtins work. */
    int (*run)(void *ctx, struct nsh *sh, const struct nsh_pipeline *p);
    /* Says whether path is a directory the user can see (wd uses it);
     * NULL accepts any path. */
    bool (*is_dir)(void *ctx, const char *path);
    void *ctx;
};

struct nsh {
    struct pad *out;
    struct nsh_ops ops;
    char wd[NSH_PATH_MAX];
    int status;          /* the last statement's status */
    bool exit_requested; /* "exit" ran; the caller ends the session */
};

void nsh_init(struct nsh *sh, struct pad *out, struct nsh_ops ops);

/* Runs one input line. Returns the last statement's status. */
int nsh_line(struct nsh *sh, const char *line);

#endif /* NSH_H */
