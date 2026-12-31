/* nsh: the nomad shell, C core (the first step; Lua comes after).
 *
 * A line is statements separated by ';' or newlines; a statement is a
 * pipeline of commands separated by '|'. Words split on spaces and
 * tabs. Quoting: '...' is literal, "..." takes \" and \\, a backslash
 * outside quotes takes the next character as is. '#' at the start of a
 * word comments out the rest of the line. There is no substitution of
 * variables into words, no globbing and no redirection: values will be
 * objects (capabilities) once the Lua layer arrives. The session
 * environment (env, path) is text only for the programs the shell
 * starts.
 *
 * Builtins (help, args, wd, path, env, source, kill, exit) run in the
 * shell. Any other command goes to nsh_ops.run, which the target composition implements over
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
/* The command search list (the shell's PATH): at most this many
 * directories, searched in order for a bare command name. */
#define NSH_PATH_DIRS 8
#define NSH_PATH_DEFAULT "/system/binaries"
/* The session environment: at most this many NAME=value words, each at
 * most NSH_ENV_LEN bytes with its NUL. */
#define NSH_ENV_MAX 32
#define NSH_ENV_LEN 256
/* A script source reads at most this much. */
#define NSH_SCRIPT_MAX 16384
/* How deep source may nest. */
#define NSH_SOURCE_DEPTH 4

struct nsh_cmd {
    int argc;
    char *argv[NSH_MAX_ARGS + 1]; /* argv[argc] == NULL */
};

struct nsh_pipeline {
    int stages; /* 0: an empty statement */
    bool background; /* ended by '&': a job that runs on its own */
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
enum nsh_parse_status nsh_parse(const char **line, const char *home, char *buf, size_t bufsz, struct nsh_pipeline *out);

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
    /* Stops a program this shell started (kill builtin): 0, or -1 when
     * no such program of ours runs. NULL: kill is unavailable. */
    int (*kill)(void *ctx, long pid);
    /* Sends a signal to a program this shell started (sigp builtin): 0,
     * or -1 when no such program of ours runs. NULL: sigp is unavailable. */
    int (*signal)(void *ctx, long pid, int sig);
    /* Says whether path is a regular file (nsh_resolve uses it); NULL:
     * a bare name never resolves. */
    bool (*is_file)(void *ctx, const char *path);
    /* Reads a whole text file into buf (at most n - 1 bytes, NUL added):
     * the byte count, or -1 when it cannot be read. NULL: source is
     * unavailable. */
    long (*read_text)(void *ctx, const char *path, char *buf, size_t n);
    /* Changes this shell's namespace. NULL source removes a binding.
     * Returns zero or an error number. */
    int (*bind_mount)(void *ctx, const char *source, const char *target);
    /* The job builtins (NSH_JOB_*): jobs, fg, bg; `arg` the job ("%n",
     * "n", NULL — the newest). Returns the status. NULL: no jobs. */
    int (*job)(void *ctx, int verb, const char *arg);
};

enum { NSH_JOB_LIST, NSH_JOB_FRONT, NSH_JOB_BACK };

struct nsh {
    struct pad *out;
    struct nsh_ops ops;
    char wd[NSH_PATH_MAX];
    int status;          /* the last statement's status */
    bool exit_requested; /* "exit" ran; the caller ends the session */
    char path[NSH_PATH_DIRS][NSH_PATH_MAX]; /* the search list */
    int path_n;
    char env[NSH_ENV_MAX][NSH_ENV_LEN]; /* NAME=value, set order */
    int env_n;
    int source_depth;
};

void nsh_init(struct nsh *sh, struct pad *out, struct nsh_ops ops);

/* Runs one input line. Returns the last statement's status. */
int nsh_line(struct nsh *sh, const char *line);

/* Finds the program a command word names: a word with '/' is a path
 * from the working directory; a bare name is looked up in the search
 * list, first match wins (ops.is_file decides). Returns 0 with the path
 * in out, or -1 when nothing matches or it does not fit n bytes. */
int nsh_resolve(const struct nsh *sh, const char *name, char *out, size_t n);

/* The search list as an environment word, "PATH=/a:/b", for the
 * programs the shell starts (libposix's execvp reads it). Returns 0,
 * or -1 when it does not fit n bytes. */
int nsh_path_env(const struct nsh *sh, char *out, size_t n);

/* Sets NAME to value in the session environment (env NAME=value does
 * the same). Names are [A-Za-z_][A-Za-z0-9_]*; PATH belongs to the
 * path builtin and PWD to wd, both refused. Returns 0, or -1 (bad
 * name, too long, the table is full). */
int nsh_env_set(struct nsh *sh, const char *name, const char *value);

/* NAME's value, or NULL. */
const char *nsh_env_get(const struct nsh *sh, const char *name);

/* Runs the script at path line by line, like typed input; an exit in
 * it ends the script, not the session. missing_ok: a file that cannot
 * be read is silently skipped (login scripts are optional). Returns the
 * last status, 1 when unreadable (and not missing_ok). */
int nsh_source(struct nsh *sh, const char *path, bool missing_ok);

#endif /* NSH_H */
