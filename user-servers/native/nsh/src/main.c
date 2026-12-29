/* nsh as a program (2026-12-15): the shell runs in its own process, a
 * pad client of its console (lwsyslogin today). It asks for each line
 * on the console's input panel, runs builtins itself and starts the
 * other commands through srv-exec as its own children: each child gets
 * a console session of its own (pad v2 CHILD) and the shell's file
 * session (srv-exec clones it). The console shows the child in front
 * and goes back to the shell when the shell says the child is gone.
 *
 * No libposix: files through nomad/fsc.h, launches over the psrv door.
 *
 * argv: "nsh" [-l] — with -l the login scripts run first (the system's
 * /system/configs/session.nsh, then $HOME/session.nsh). The environment
 * gives USER, HOME and PWD; every other NAME=value joins the session
 * environment. */
#include "nsh.h"

#include <nomad.h>
#include <nomad/fsc.h>
#include <nomad/fsfile.h>
#include <nomad/launch.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/padconsole.h>
#include <nomad/proto/fs.h>
#include <nomad/proto/pad.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FS_VA UINT64_C(0x620000000000)
#define PAD_RING_VA UINT64_C(0x630000000000)
#define PM_VA UINT64_C(0x640000000000)

#define SYSTEM_SESSION_SCRIPT "/system/configs/session.nsh"
#define USER_SESSION_SCRIPT "session.nsh"
/* The birth blob srv-exec bakes for a child: argv, envp, fd rows. */
#define BLOB_MAX 4096
#define ENV_WORDS (NSH_ENV_MAX + 8)

/* PM statuses (abi/permabi). */
#define PM_OK 0
#define PM_E_NO_AUTHORITY 2
#define PM_E_BAD_HANDLE 3
#define PM_E_BAD_MANIFEST 4
#define PM_E_SIGNATURE 5
#define PM_E_NO_SERVICE 6

struct shell {
    struct pad out;
    struct nsh sh;
    struct nm_fs fs;
    struct nm_pm pm;
    bool fs_up, pm_up;
    const char *user;
};

static struct shell S;

/* Jobs (process model Г4): every command leads a process group of its
 * own; one is in front (the shell waits for it), the others run or
 * stand in the background, their console sessions out of sight. */
#define JOBS_MAX 8
#define SIG_HUP 1
#define SIG_INT 2
#define SIG_KILL 9
#define SIG_CONT 18
#define SIG_TSTP 20
struct job {
    bool used, stopped;
    int id;
    int64_t pid; /* the first stage: also the group's id */
    uint64_t session; /* the last stage's console, the one shown */
    char name[32];
    /* The stages of a pipeline (one for a plain command). */
    int n;
    int64_t pids[NSH_MAX_STAGES];
    uint64_t sessions[NSH_MAX_STAGES];
    bool done[NSH_MAX_STAGES];
    int status; /* the last stage's, once it ended */
};
static struct job jobs[JOBS_MAX];

/* --- Files ---------------------------------------------------------------- */

static uint64_t open_abs(const char *path, uint64_t *handle) {
    return nm_fs_open(&S.fs, S.sh.wd, path, strlen(path), handle);
}

static bool kind_is(const char *path, unsigned want) {
    uint64_t h;
    if (!S.fs_up || open_abs(path, &h) != NM_FS_OK)
        return false;
    unsigned kind = 0;
    bool ok = nm_fs_kind(&S.fs, h, &kind) == NM_FS_OK && kind == want;
    nm_fs_close(&S.fs, h);
    return ok;
}

static bool is_file(void *ctx, const char *path) {
    (void)ctx;
    return kind_is(path, NM_FS_KIND_FILE);
}

static bool is_dir(void *ctx, const char *path) {
    (void)ctx;
    return kind_is(path, NM_FS_KIND_DIR);
}

static long read_text(void *ctx, const char *path, char *buf, size_t n) {
    (void)ctx;
    uint64_t h;
    if (n == 0 || !S.fs_up || open_abs(path, &h) != NM_FS_OK)
        return -1;
    size_t got = 0;
    long rc = -1;
    for (;;) {
        size_t len = 0;
        if (nm_fs_read_page(&S.fs, h, got, &len) != NM_FS_OK)
            break;
        if (len == 0) {
            rc = (long)got;
            break;
        }
        if (len > n - 1 - got)
            len = n - 1 - got;
        memcpy(buf + got, S.fs.page, len);
        got += len;
        if (got == n - 1) {
            rc = (long)got;
            break;
        }
    }
    nm_fs_close(&S.fs, h);
    buf[rc < 0 ? 0 : got] = 0;
    return rc;
}

/* mount --bind / umount in this shell's namespace (its file session;
 * children cloned from it later see the binding). */
static int bind_mount(void *ctx, const char *source, const char *target) {
    (void)ctx;
    if (!S.fs_up)
        return 5; /* EIO */
    char abs[NSH_PATH_MAX];
    if (nsh_path_join(S.sh.wd, target, abs, sizeof abs) != 0)
        return 36; /* ENAMETOOLONG */
    uint64_t status, h = 0;
    if (source) {
        if ((status = open_abs(source, &h)) != NM_FS_OK)
            return 2; /* ENOENT */
        strcpy((char *)S.fs.page, abs);
        status = nm_fs_request(&S.fs, NM_FS_OP_MOUNT, h, 0, true, nullptr, nullptr);
        nm_fs_close(&S.fs, h);
    } else {
        strcpy((char *)S.fs.page, abs);
        status = nm_fs_request(&S.fs, NM_FS_OP_UMOUNT, 0, 0, true, nullptr, nullptr);
    }
    return status == NM_FS_OK ? 0 : status == NM_FS_E_PERM ? 1 /* EPERM */ : 22 /* EINVAL */;
}

/* --- Programs ------------------------------------------------------------- */

static int kill_program(void *ctx, long pid) {
    (void)ctx;
    uint64_t out[2];
    return S.pm_up && nm_pm_call(&S.pm, NM_PM_OP_KILL, (uint64_t)pid, 0, out) == PM_OK ? 0 : -1;
}

static int signal_program(void *ctx, long pid, int sig) {
    (void)ctx;
    uint64_t out[2];
    return S.pm_up && nm_pm_call(&S.pm, NM_PM_OP_SIGNAL, (uint64_t)pid, (uint64_t)sig, out) == PM_OK ? 0 : -1;
}

static bool blob_put(char *blob, size_t *at, const char *word) {
    size_t n = strlen(word) + 1;
    if (*at + n > BLOB_MAX)
        return false;
    memcpy(blob + *at, word, n);
    *at += n;
    return true;
}

/* argv, then envp, then the fd section (each closed by an empty row).
 * A terminal child's three standard descriptors are its console
 * (libposix's console plane, read-write). In a pipeline stdin and stdout
 * may be pipe ends instead (`in`/`out`: id << 2 | end, 0 = the console).
 * The first stage has no input: the last one's console is the one shown,
 * and nobody could answer it. */
static size_t birth_blob(char *blob, char *const argv[], const char *const envp[], bool terminal, uint64_t in,
                         uint64_t out) {
    size_t at = 0;
    for (int i = 0; argv[i]; i++)
        if (!blob_put(blob, &at, argv[i]))
            return 0;
    if (!blob_put(blob, &at, ""))
        return 0;
    for (int i = 0; envp[i]; i++)
        if (!blob_put(blob, &at, envp[i]))
            return 0;
    if (!blob_put(blob, &at, ""))
        return 0;
    if (terminal || in || out) {
        char r0[48], r1[48];
        if (in)
            snprintf(r0, sizeof r0, "0:%llu:0:0:%d:0", (unsigned long long)in, NM_PM_PLANE_PIPE);
        else
            snprintf(r0, sizeof r0, terminal ? "0:0:2:0:1:0" : "0:0:0:0:2:0");
        if (out)
            snprintf(r1, sizeof r1, "1:%llu:1:0:%d:0", (unsigned long long)out, NM_PM_PLANE_PIPE);
        else
            snprintf(r1, sizeof r1, "1:0:2:0:1:0");
        if (!(blob_put(blob, &at, "map") && blob_put(blob, &at, r0) && blob_put(blob, &at, r1) &&
              blob_put(blob, &at, "2:0:2:0:1:0")))
            return 0;
    }
    if (!blob_put(blob, &at, ""))
        return 0;
    return at;
}

/* The environment a child gets: PWD and PATH from the shell, then the
 * session environment, then `extra` words the session did not set. */
static void child_env(const char *envp[ENV_WORDS], char *wd, size_t wd_n, char *search, size_t search_n,
                      const char *const *extra) {
    int n = 0;
    snprintf(wd, wd_n, "PWD=%s", S.sh.wd);
    envp[n++] = wd;
    if (nsh_path_env(&S.sh, search, search_n) == 0)
        envp[n++] = search;
    for (int i = 0; i < S.sh.env_n && n < ENV_WORDS - 1; i++)
        envp[n++] = S.sh.env[i];
    for (; extra && *extra && n < ENV_WORDS - 1; extra++) {
        size_t nl = (size_t)(strchr(*extra, '=') - *extra);
        char name[32];
        if (nl >= sizeof name)
            continue;
        memcpy(name, *extra, nl);
        name[nl] = 0;
        if (!nsh_env_get(&S.sh, name))
            envp[n++] = *extra;
    }
    envp[n] = nullptr;
}

/* srv-exec's LAUNCH: the image (and its manifest beside it, for a boot
 * pack), the birth blob streamed in 16-byte words, the console sender.
 * The shell conveys no file session and no purse: srv-exec gives the
 * child the shell's own. The pid, or a negative PM status. */
static int64_t launch(const char *path, const char *blob, size_t blob_len, bool terminal, uint64_t sender,
                      int64_t group, const uint64_t passes[2]) {
    uint64_t image, sidecar, out[2];
    if (open_abs(path, &image) != NM_FS_OK)
        return -(int64_t)PM_E_BAD_HANDLE;
    char mf[NSH_PATH_MAX + 4];
    snprintf(mf, sizeof mf, "%s.mf", path);
    if (open_abs(mf, &sidecar) != NM_FS_OK)
        sidecar = image;
    int64_t result = -1;
    for (size_t at = 0; at < blob_len; at += 16) {
        uint64_t w[2] = {0, 0};
        memcpy(w, blob + at, blob_len - at < 16 ? blob_len - at : 16);
        if (nm_pm_call(&S.pm, NM_PM_OP_ARGV, w[0], w[1], out) != PM_OK)
            goto done;
    }
    /* The pipe ends it gets (id << 2 | end; 0 = none). */
    for (int k = 0; k < 2; k++)
        if (passes[k] && nm_pm_call(&S.pm, NM_PM_OP_PIPE_PASS, passes[k] >> 2, passes[k] & 3, out) != PM_OK)
            goto done;
    /* A group of its own (or the pipeline's, its first stage's): the
     * job's signals reach it and its children, never the shell. */
    (void)nm_pm_call(&S.pm, NM_PM_OP_LAUNCH_ATTR, NM_PM_ATTR_PGROUP, (uint64_t)group, out);
    const uint64_t caps[4] = {sender, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    uint64_t proc = NM_VOID_CAP;
    int64_t status = nm_pm_call_caps(&S.pm, terminal ? NM_PM_OP_LAUNCH_TERMINAL : NM_PM_OP_LAUNCH_PAD, image,
                                     sidecar, caps, out, &proc);
    if (proc != NM_VOID_CAP)
        (void)nomad_cap_destroy(proc);
    result = status == PM_OK ? (int64_t)out[0] : status < 0 ? -1 : -status;
done:
    if (result < 0) /* what was sent for it is not for the next launch */
        (void)nm_pm_call(&S.pm, NM_PM_OP_ARGV_RESET, 0, 0, out);
    if (sidecar != image)
        nm_fs_close(&S.fs, sidecar);
    nm_fs_close(&S.fs, image);
    return result;
}

/* The death word (abi/permabi): exit code, or 128 + the signal (a
 * kill, a fault, or a libposix default action: PM_EXIT_SIGNALED). */
static int death_status(uint64_t word) {
    switch (word >> 60) {
    case 2:
        return 128 + 9;
    case 4:
        return 128 + 11;
    default:
        if ((word & (1ull << 30)) && (word & 0x7f))
            return 128 + (int)(word & 0x7f);
        return (int)(word & 0xff);
    }
}

static void signal_job(const struct job *j, int sig) {
    uint64_t out[2];
    (void)nm_pm_call(&S.pm, NM_PM_OP_SIGNAL, (uint64_t)j->pid, (uint64_t)sig | NM_PM_SIGNAL_GROUP, out);
}

static struct job *new_job(int64_t pid, uint64_t session, const char *name) {
    int id = 1;
    for (bool taken = true; taken; id++) {
        taken = false;
        for (int i = 0; i < JOBS_MAX; i++)
            taken |= jobs[i].used && jobs[i].id == id;
        if (!taken)
            break;
    }
    for (int i = 0; i < JOBS_MAX; i++) {
        if (jobs[i].used)
            continue;
        jobs[i] = (struct job){.used = true, .id = id, .pid = pid, .session = session, .n = 1};
        jobs[i].pids[0] = pid;
        jobs[i].sessions[0] = session;
        snprintf(jobs[i].name, sizeof jobs[i].name, "%s", name);
        return &jobs[i];
    }
    return nullptr;
}

/* The job ended with `status`: its console session goes. */
static void end_job(struct job *j, int status) {
    for (int k = 0; k < j->n; k++)
        pad_console_child_end(&S.out, j->sessions[k], status);
    *j = (struct job){0};
}

/* How long a program that heard SIGHUP may tidy up. */
#define HANGUP_MS 1000u

/* The console is gone, and the jobs go with it: SIGHUP (and SIGCONT, for
 * a stopped one), and after HANGUP_MS whoever is left is killed. */
static void hang_up(struct job *j) {
    signal_job(j, SIG_HUP);
    if (j->stopped)
        signal_job(j, SIG_CONT);
    j->stopped = false;
}

/* Waits for the job in front: its end (the status), or its stop (it goes
 * to the background; 128 + the signal). Ctrl+C on the console sends the
 * job SIGINT, a second one SIGKILL; Ctrl+Z sends SIGTSTP (a program that
 * cannot stop — no runtime — goes on). A console that goes away ends the
 * job. The wait parks on the console's wake handle: srv-exec rings it at
 * the death or stop, the console at a key and at its end. */
static int wait_job(struct job *j) {
    uint64_t wake = pad_console_wake(&S.out);
    uint32_t cancels = pad_console_cancels(&S.out), suspends = pad_console_suspends(&S.out);
    int hits = 0;
    uint64_t hung = 0; /* when the job, hung up, is killed */
    struct nm_waiter w = {.sync = wake};
    for (int k = j->n - 1; k >= 0;) {
        if (j->done[k]) {
            k--;
            continue;
        }
        uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP}, out[2];
        uint64_t flags = NM_PM_WAIT_NOHANG | NM_PM_WAIT_STOPPED;
        if (wake) {
            int64_t ref = nomad_cap_mint(wake, NOMAD_CAP_OWNED, NOMAD_RIGHT_SIGNAL | NOMAD_RIGHT_TRANSFER, 0);
            if (ref >= 0) {
                caps[0] = (uint64_t)ref;
                flags = NM_PM_WAIT_PARK | NM_PM_WAIT_STOPPED;
            }
        }
        int64_t st = nm_pm_call_caps(&S.pm, NM_PM_OP_WAIT, (uint64_t)j->pids[k], flags, caps, out, nullptr);
        if (st != PM_OK) {
            j->done[k] = true;
            if (k == j->n - 1)
                j->status = 1;
            continue;
        }
        if (out[0] != 0 && out[1] >> 60 == 0 && (out[1] & NM_PM_STATE_STOPPED)) {
            j->stopped = true;
            pad_console_child_show(&S.out, j->session, false);
            pad_text(&S.out, PAD_DIM, "[%d] stopped  %s", j->id, j->name);
            return 128 + (int)(out[1] & 0x7f);
        }
        if (out[0] != 0 && out[1] >> 60 != 0) {
            j->done[k] = true;
            if (k == j->n - 1)
                j->status = death_status(out[1]);
            continue;
        }
        if (wake)
            (void)nm_waiter_wait(&w, nm_deadline_ms(1000));
        else
            nm_sleep_ms(20);
        if (pad_console_gone(&S.out)) {
            if (!hung) {
                hung = nm_deadline_ms(HANGUP_MS);
                hang_up(j);
            } else if ((uint64_t)nomad_time_now() >= hung) {
                signal_job(j, SIG_KILL);
            }
            continue;
        }
        uint32_t now = pad_console_cancels(&S.out);
        if (now != cancels) {
            cancels = now;
            signal_job(j, ++hits == 1 ? SIG_INT : SIG_KILL);
            pad_text(&S.out, PAD_DIM, "^C");
        }
        now = pad_console_suspends(&S.out);
        if (now != suspends) {
            suspends = now;
            signal_job(j, SIG_TSTP);
        }
    }
    return j->status;
}

/* Jobs that ended in the background: said once, at the next prompt. */
static void reap_jobs(void) {
    for (int i = 0; i < JOBS_MAX; i++) {
        struct job *j = &jobs[i];
        if (!j->used)
            continue;
        bool all = true;
        for (int k = 0; k < j->n; k++) {
            if (j->done[k])
                continue;
            uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP}, out[2] = {0, 0};
            if (nm_pm_call_caps(&S.pm, NM_PM_OP_WAIT, (uint64_t)j->pids[k], NM_PM_WAIT_NOHANG, caps, out, nullptr) !=
                    PM_OK ||
                (out[0] != 0 && out[1] >> 60 != 0)) {
                j->done[k] = true;
                if (k == j->n - 1)
                    j->status = out[0] != 0 && out[1] >> 60 != 0 ? death_status(out[1]) : 1;
            } else {
                all = false;
            }
        }
        if (!all)
            continue;
        int status = j->status;
        pad_text(&S.out, PAD_DIM, "[%d] done (%d)  %s", j->id, status, j->name);
        end_job(j, status);
    }
}

/* The shell ends: so do the jobs it leaves in the background. */
static void end_jobs(void) {
    bool any = false;
    for (int i = 0; i < JOBS_MAX; i++)
        if (jobs[i].used) {
            hang_up(&jobs[i]);
            any = true;
        }
    for (unsigned ms = 0; any && ms < HANGUP_MS; ms += 20) {
        nm_sleep_ms(20);
        reap_jobs();
        any = false;
        for (int i = 0; i < JOBS_MAX; i++)
            any |= jobs[i].used;
    }
    for (int i = 0; i < JOBS_MAX; i++)
        if (jobs[i].used)
            signal_job(&jobs[i], SIG_KILL);
}

/* "%n", "n" or nothing (the newest job). */
static struct job *find_job(const char *arg) {
    struct job *best = nullptr;
    if (arg && *arg) {
        int id = atoi(arg[0] == '%' ? arg + 1 : arg);
        for (int i = 0; i < JOBS_MAX; i++)
            if (jobs[i].used && jobs[i].id == id)
                return &jobs[i];
        return nullptr;
    }
    for (int i = 0; i < JOBS_MAX; i++)
        if (jobs[i].used && (!best || jobs[i].id > best->id))
            best = &jobs[i];
    return best;
}

/* The jobs/fg/bg builtins (nsh_ops.job). */
static int job_command(void *ctx, int verb, const char *arg) {
    (void)ctx;
    if (verb == NSH_JOB_LIST) {
        for (int i = 0; i < JOBS_MAX; i++)
            if (jobs[i].used)
                pad_text(&S.out, PAD_NORMAL, "[%d] %-8s %lld  %s", jobs[i].id, jobs[i].stopped ? "stopped" : "running",
                         (long long)jobs[i].pid, jobs[i].name);
        return 0;
    }
    struct job *j = find_job(arg);
    if (!j) {
        pad_text(&S.out, PAD_ERROR, "nsh: %s: no such job", arg && *arg ? arg : "current");
        return 1;
    }
    if (verb == NSH_JOB_BACK) {
        if (j->stopped)
            signal_job(j, SIG_CONT);
        j->stopped = false;
        pad_text(&S.out, PAD_DIM, "[%d] %s &", j->id, j->name);
        return 0;
    }
    pad_console_child_show(&S.out, j->session, true);
    if (j->stopped)
        signal_job(j, SIG_CONT);
    j->stopped = false;
    int status = wait_job(j);
    if (!j->stopped)
        end_job(j, status);
    return status;
}

/* Why a program did not start: -1 for "not found", else 126. */
static int not_started(const char *name, const char *path, int64_t error) {
    switch (-error) {
    case PM_E_BAD_HANDLE:
        if (!is_file(nullptr, path))
            return -1;
        pad_text(&S.out, PAD_ERROR, "nsh: %s: not started, it has no manifest (%s.mf, see nomad-bundle)", name, name);
        break;
    case PM_E_NO_AUTHORITY:
    case PM_E_NO_SERVICE:
        pad_text(&S.out, PAD_ERROR, "nsh: %s: denied, the account does not hold a service it needs", name);
        break;
    case PM_E_BAD_MANIFEST:
        pad_text(&S.out, PAD_ERROR, "nsh: %s: not a program (no valid manifest)", name);
        break;
    case PM_E_SIGNATURE:
        pad_text(&S.out, PAD_ERROR, "nsh: %s: the signature is not trusted", name);
        break;
    default:
        pad_text(&S.out, PAD_ERROR, "nsh: %s: cannot start (error %d)", name, (int)-error);
    }
    return 126;
}

/* The ported fullscreen programs use a terminal; "!name" asks for one.
 * (Until manifests say which console a program wants.) */
static bool wants_terminal(const char *path, int argc) {
    static const char *const terminal[] = {
        "/games/nethack/nethack", "/apps/jove/jove", "/apps/lynx/lynx", "/system/binaries/visuedit",
        "/system/binaries/policyedit", "/system/binaries/vistaskmgr", "/system/posix/bin/vi", "/system/posix/bin/less",
    };
    /* A shell with nothing to run asks for commands. */
    if (argc == 1 && (!strcmp(path, "/system/posix/bin/sh") || !strcmp(path, "/system/posix/bin/ash")))
        return true;
    for (size_t i = 0; i < sizeof terminal / sizeof *terminal; i++)
        if (!strcmp(path, terminal[i]))
            return true;
    return false;
}

/* One stage, ready to start: its path, argv (argv[0] as typed, without
 * '!') and whether it wants a terminal. -1: not found. */
struct stage {
    char path[NSH_PATH_MAX];
    char script[NSH_PATH_MAX]; /* what `interpreter` reads, if anything */
    struct nm_script interpreter;
    char *argv[NSH_MAX_ARGS + 3];
    char *typed;
    bool terminal;
};

static int resolve_stage(struct nsh *sh, const struct nsh_cmd *cmd, struct stage *st) {
    memcpy(st->argv, cmd->argv, sizeof cmd->argv);
    const char *name = st->argv[0];
    st->terminal = name[0] == '!';
    if (st->terminal)
        name++;
    st->typed = (char *)name;
    if (!strcmp(name, "nethack") || !strcmp(name, "/games/nethack"))
        name = "/games/nethack/nethack";
    if (!name[0])
        return -1;
    if (nsh_resolve(sh, name, st->path, sizeof st->path) != 0 || !is_file(nullptr, st->path))
        return -1;
    st->terminal = st->terminal || wants_terminal(st->path, cmd->argc);
    st->argv[0] = st->typed;
    if (nm_script(&S.fs, st->path, &st->interpreter)) {
        int extra = st->interpreter.argument ? 2 : 1;
        memmove(st->argv + 1 + extra, st->argv + 1, (size_t)cmd->argc * sizeof *st->argv);
        strcpy(st->script, st->path);
        strcpy(st->path, st->interpreter.interpreter);
        st->argv[0] = st->path;
        if (st->interpreter.argument)
            st->argv[1] = (char *)st->interpreter.argument;
        st->argv[extra] = st->script;
    }
    return 0;
}

/* Starts one stage under its own console session: in/out are its pipe
 * ends (id << 2 | end, 0 = the console), group the pipeline's (0: a group
 * of its own). The pid, or -1 with the shell's status in *why (-1: not
 * found, said by the caller; otherwise said here). */
static int64_t start_stage(struct stage *st, uint64_t in, uint64_t out, int64_t group, uint64_t *session, int *why) {
    static char wd[NSH_PATH_MAX + 8], search[NSH_PATH_DIRS * (NSH_PATH_MAX + 1) + 8];
    const char *env[ENV_WORDS];
    child_env(env, wd, sizeof wd, search, sizeof search,
              st->terminal ? (const char *const[]){"TERM=linux", "HOME=/tmp", nullptr} : nullptr);
    static char blob[BLOB_MAX];
    size_t blob_len = birth_blob(blob, st->argv, env, st->terminal, in, out);
    if (blob_len == 0) {
        pad_text(&S.out, PAD_ERROR, "nsh: %s: the arguments are too long", st->typed);
        *why = 2;
        return -1;
    }
    const char *base = strrchr(st->typed, '/');
    int64_t sender = pad_console_child(&S.out, st->terminal ? NM_PAD_CHILD_TERMINAL : NM_PAD_CHILD_PAD,
                                       base ? base + 1 : st->typed, session);
    if (sender < 0) {
        pad_text(&S.out, PAD_ERROR, "nsh: the console gave no session for %s", st->typed);
        *why = 126;
        return -1;
    }
    const uint64_t passes[2] = {in, out};
    int64_t pid = launch(st->path, blob, blob_len, st->terminal, (uint64_t)sender, group, passes);
    if (pid < 0) {
        pad_console_child_end(&S.out, *session, 0);
        *why = not_started(st->typed, st->path, pid);
        return -1;
    }
    return pid;
}

/* The job in front: waited for; a background one said. */
static int run_job(struct job *j, bool background) {
    if (background) {
        pad_console_child_show(&S.out, j->session, false);
        pad_text(&S.out, PAD_DIM, "[%d] %lld", j->id, (long long)j->pid);
        return 0;
    }
    int status = wait_job(j);
    if (!j->stopped)
        end_job(j, status);
    return status;
}

/* `a | b | c`: a pipe between each two stages (srv-exec keeps them), all
 * stages in the first one's process group, one job; the status is the
 * last stage's. A program that does not read its fd rows (a native one)
 * talks to its console as before, and the stage after it sees the end. */
static int run_pipeline_of_programs(struct nsh *sh, const struct nsh_pipeline *p) {
    static struct stage st[NSH_MAX_STAGES];
    for (int i = 0; i < p->stages; i++) {
        if (resolve_stage(sh, &p->cmd[i], &st[i]) != 0) {
            pad_text(&S.out, PAD_ERROR, "nsh: %s: not found", p->cmd[i].argv[0]);
            return 127;
        }
        if (st[i].terminal) {
            pad_text(&S.out, PAD_ERROR, "nsh: %s: a terminal program cannot be part of a pipeline", st[i].typed);
            return 2;
        }
    }
    uint64_t ids[NSH_MAX_STAGES] = {0}, out[2];
    int made = 0;
    for (; made < p->stages - 1; made++) {
        if (nm_pm_call(&S.pm, NM_PM_OP_PIPE_CREATE, 0, 0, out) != PM_OK)
            break;
        ids[made] = out[0];
        /* The shell never maps the page: its frame cap goes. */
        (void)nomad_cap_destroy(out[1]);
    }
    struct job tmp = {0};
    struct job *j = nullptr;
    int status = 126;
    if (made < p->stages - 1) {
        pad_text(&S.out, PAD_ERROR, "nsh: no pipe for the pipeline");
        goto close_pipes;
    }
    int64_t group = 0;
    for (int i = 0; i < p->stages; i++) {
        uint64_t in = i > 0 ? ids[i - 1] << 2 | NM_PM_PIPE_READ : 0;
        uint64_t to = i < p->stages - 1 ? ids[i] << 2 | NM_PM_PIPE_WRITE : 0;
        uint64_t session = 0;
        int why = 126;
        /* The console gives a session only under the one in front: the
         * stage before leaves it, and the last one stays. */
        if (i > 0)
            pad_console_child_show(&S.out, j->session, false);
        int64_t pid = start_stage(&st[i], in, to, group, &session, &why);
        if (pid < 0) {
            /* The stages already running go with their group. */
            if (group)
                (void)nm_pm_call(&S.pm, NM_PM_OP_SIGNAL, (uint64_t)group, SIG_KILL | NM_PM_SIGNAL_GROUP, out);
            if (why == -1)
                pad_text(&S.out, PAD_ERROR, "nsh: %s: not found", st[i].typed);
            status = why == -1 ? 127 : why;
            if (j) {
                (void)wait_job(j);
                end_job(j, status);
            }
            goto close_pipes;
        }
        if (i == 0) {
            group = pid;
            j = new_job(pid, session, st[0].typed);
            if (!j) {
                j = &tmp;
                *j = (struct job){.used = true, .pid = pid};
            }
            j->n = 0;
        }
        j->pids[j->n] = pid;
        j->sessions[j->n] = session;
        j->done[j->n] = false;
        j->n++;
        j->session = session; /* the last stage's console is the one shown */
    }
    /* The ends are the stages' now. */
    for (int i = 0; i < made; i++)
        (void)nm_pm_call(&S.pm, NM_PM_OP_PIPE_CLOSE, ids[i], NM_PM_PIPE_READ | NM_PM_PIPE_WRITE, out);
    made = 0;
    snprintf(j->name, sizeof j->name, "%s | ...", st[0].typed);
    status = run_job(j, p->background && j != &tmp);
    return status;
close_pipes:
    for (int i = 0; i < made; i++)
        (void)nm_pm_call(&S.pm, NM_PM_OP_PIPE_CLOSE, ids[i], NM_PM_PIPE_READ | NM_PM_PIPE_WRITE, out);
    return status;
}

static int run_external(void *ctx, struct nsh *sh, const struct nsh_pipeline *p) {
    (void)ctx;
    if (!S.pm_up) {
        pad_text(sh->out, PAD_ERROR, "nsh: no launcher (psrv) for this shell");
        return 126;
    }
    if (p->stages != 1)
        return run_pipeline_of_programs(sh, p);
    static struct stage one;
    if (resolve_stage(sh, &p->cmd[0], &one) != 0)
        return -1;
    uint64_t session = 0;
    int why = 126;
    int64_t pid = start_stage(&one, 0, 0, 0, &session, &why);
    if (pid < 0)
        return why;
    const char *base = strrchr(one.typed, '/');
    struct job *j = new_job(pid, session, base ? base + 1 : one.typed);
    if (!j) {
        /* No room to keep it as a job: in front, to the end. */
        struct job tmp = {.used = true, .pid = pid, .session = session, .n = 1};
        tmp.pids[0] = pid;
        tmp.sessions[0] = session;
        int status = wait_job(&tmp);
        end_job(&tmp, status);
        return status;
    }
    return run_job(j, p->background);
}

/* --- The session ------------------------------------------------------- */

static void import_env(char **envp) {
    for (; envp && *envp; envp++) {
        const char *eq = strchr(*envp, '=');
        if (!eq || (size_t)(eq - *envp) >= 32)
            continue;
        char name[32];
        memcpy(name, *envp, (size_t)(eq - *envp));
        name[eq - *envp] = 0;
        if (!strcmp(name, "PWD")) {
            if (eq[1] == '/' && strlen(eq + 1) < sizeof S.sh.wd && is_dir(nullptr, eq + 1))
                strcpy(S.sh.wd, eq + 1);
            continue;
        }
        if (!strcmp(name, "PATH"))
            continue;
        (void)nsh_env_set(&S.sh, name, eq + 1);
    }
}

static void login_scripts(void) {
    const char *home = nsh_env_get(&S.sh, "HOME");
    nsh_source(&S.sh, SYSTEM_SESSION_SCRIPT, true);
    char mine[NSH_PATH_MAX];
    if (home && snprintf(mine, sizeof mine, "%s/%s", home, USER_SESSION_SCRIPT) < (int)sizeof mine)
        nsh_source(&S.sh, mine, true);
    S.sh.status = 0;
}

int main(int argc, char **argv, char **envp) {
    if (pad_console_open(&S.out, PAD_RING_VA) != 0)
        return 70; /* a shell needs its console */
    S.fs_up = nm_fs_connect(&S.fs, FS_VA) == 0;
    S.pm_up = nm_pm_open(&S.pm, PM_VA) == 0;
    nsh_init(&S.sh, &S.out,
             (struct nsh_ops){.run = run_external,
                              .is_dir = is_dir,
                              .ctx = &S,
                              .kill = kill_program,
                              .signal = signal_program,
                              .job = job_command,
                              .is_file = is_file,
                              .read_text = read_text,
                              .bind_mount = bind_mount});
    import_env(envp);
    S.user = nsh_env_get(&S.sh, "USER");
    if (!S.user)
        S.user = "?";
    if (!S.fs_up)
        pad_text(&S.out, PAD_ERROR, "nsh: no file session");
    if (argc > 1 && !strcmp(argv[1], "-l")) {
        login_scripts();
        pad_text(&S.out, PAD_STRONG, "welcome, %s. Try help, ld, path, env, tasks or load.", S.user);
    }

    static char line[NM_PAD_ANSWER_MAX + 1];
    char prompt[NSH_PATH_MAX + 48];
    for (;;) {
        snprintf(prompt, sizeof prompt, "%s:%s $ ", S.user, S.sh.wd);
        reap_jobs();
        int n = pad_console_ask(&S.out, prompt, false, line, sizeof line);
        if (n == -1)
            break; /* the console is gone */
        if (n < 0)
            continue; /* Escape: a fresh line */
        nsh_line(&S.sh, line);
        if (S.sh.exit_requested)
            break;
    }
    int status = S.sh.status;
    end_jobs();
    (void)pad_close(&S.out);
    pad_console_close(&S.out);
    if (S.pm_up)
        nm_pm_close(&S.pm);
    if (S.fs_up)
        nm_fs_disconnect(&S.fs);
    return status;
}
