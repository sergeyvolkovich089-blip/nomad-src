/* lwsyslogin on the target: the boot framebuffer, seat0 through
 * srv-input, LOGON through srv-auth, then nsh in-process with its
 * records drawn on the screen. See login.h for the design. */
#include "keymap.h"
#include "login.h"
#include "padhost.h"
#include "term.h"
#include "terminal.h"

#include "../../nsh/src/nsh.h"

#include <nomad.h>
#include <nomad/gfx.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/proto/input.h>
#include <nomad/proto/term.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* This program's own windows (below libc's 0x7D00_0000_0000). */
#define FB_VA UINT64_C(0x610000000000)
#define SESSION_VA UINT64_C(0x620000000000) /* rings, 2 pages each */
#define PM_SESSION_VA (SESSION_VA + 0x30000) /* kill's short session */
#define RING_VA UINT64_C(0x621000000000)
#define SAS_RING_VA (RING_VA + 0x10000)
#define SCRATCH_VA UINT64_C(0x622000000000)

#define ROLE_OWNER NM_TAG('i', 'o', 'w', 'n')
#define ROLE_ADMIN NM_TAG('i', 'a', 'd', 'm')
#define AUTH_BRAND NM_TAG('a', 's', 'r', 'v')

static void die(const char *why) {
    nm_log(why);
    exit(1);
}

/* --- The screen --------------------------------------------------------- */

struct screen {
    struct gfx_surface fb;   /* the device */
    struct gfx_surface back; /* what we draw */
};

static void open_screen(struct screen *sc) {
    const struct nm_entry *e = nm_tranche_find(NM_ROLE_DISPLAY, 0, 0);
    if (!e)
        die("lwsyslogin: no framebuffer");
    int width = (int)((e->badge >> 16) & 0xFFFF);
    size_t pitch = (size_t)((e->badge >> 32) & 0xFFFF);
    uint8_t format = (uint8_t)((e->badge >> 48) & 0xFF);
    int height = (int)(e->aux >> 32);
    if (width == 0 || pitch < (size_t)width || height == 0)
        die("lwsyslogin: bad fb geometry");
    if (nm_map(e->handle, 0, FB_VA, NOMAD_MAP_CACHE_WC) < 0 && nm_map(e->handle, 0, FB_VA, 0) < 0)
        die("lwsyslogin: fb map refused");
    sc->fb = (struct gfx_surface){(uint32_t *)(uintptr_t)FB_VA, pitch, width, height, format};
    uint32_t *back = malloc((size_t)width * (size_t)height * sizeof(uint32_t));
    if (!back)
        die("lwsyslogin: no memory");
    sc->back = (struct gfx_surface){back, (size_t)width, width, height, format};
}

static void present(struct screen *sc, int lo, int hi) {
    if (lo < 0)
        lo = 0;
    if (hi > sc->fb.height)
        hi = sc->fb.height;
    for (int y = lo; y < hi; y++)
        memcpy(sc->fb.base + (size_t)y * sc->fb.pitch, sc->back.base + (size_t)y * sc->back.pitch,
               (size_t)sc->fb.width * sizeof(uint32_t));
}

/* --- The clock ---------------------------------------------------------- */

static void now(struct lw_clock *c) {
    int64_t ns = nomad_time_realtime();
    int64_t secs = ns > 0 ? ns / 1000000000 : 0;
    int64_t days = secs / 86400, rem = secs % 86400;
    c->hour = (int)(rem / 3600);
    c->min = (int)(rem / 60 % 60);
    /* Days since 1970-01-01 to a civil date (Howard Hinnant). */
    int64_t z = days + 719468;
    int64_t era = z / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    c->day = (int)(doy - (153 * mp + 2) / 5 + 1);
    c->mon = (int)(mp < 10 ? mp + 3 : mp - 9);
    c->year = (int)(yoe + era * 400 + (c->mon <= 2));
}

/* srv-input reserves the SAS usages and sends them on a private lane.
 * Merge the two streams in device order before applying modifiers. */
#define KEY_BATCH 32
struct keyboard {
    struct nm_seat owner, sas;
    struct lw_keys keys;
    bool del;
    /* The one park point (2026-12-08): the seats' wake lanes, the
     * session doors and the children's deaths all ring this handle. */
    struct nm_waiter waiter;
};

/* Wake bits on the waiter (a child's death rings it with its pid). */
#define WAKE_KEYS 1u
#define WAKE_SAS 2u
#define WAKE_SESSION 4u
/* The safety net: no source is polled, but a lost wake costs at most
 * this long; the clock's minute also rides it. */
#define IDLE_MS 1000u

static void wait_events(struct keyboard *kbd, unsigned ms) {
    (void)nm_waiter_wait(&kbd->waiter, nm_deadline_ms(ms < IDLE_MS ? ms : IDLE_MS));
}

struct key_event {
    struct nm_input_event raw;
    bool reserved;
};

static size_t poll_keys(struct keyboard *kbd, struct key_event out[2 * KEY_BATCH]) {
    struct nm_input_event ordinary[KEY_BATCH], reserved[KEY_BATCH];
    size_t n = nm_seat_poll(&kbd->owner, ordinary, KEY_BATCH);
    size_t m = nm_seat_poll(&kbd->sas, reserved, KEY_BATCH);
    size_t i = 0, j = 0;
    while (i < n || j < m) {
        bool sas = i == n || (j < m && (reserved[j].time_ns < ordinary[i].time_ns ||
            (reserved[j].time_ns == ordinary[i].time_ns && reserved[j].seq < ordinary[i].seq)));
        size_t index = i + j;
        out[index].reserved = sas;
        out[index].raw = sas ? reserved[j++] : ordinary[i++];
    }
    return n + m;
}

static bool secure_attention(struct keyboard *kbd, const struct nm_input_event *ev) {
    bool armed = kbd->keys.lctrl && kbd->keys.lalt && kbd->del;
    (void)lw_keys_layout(&kbd->keys, ev->usage, ev->value);
    if (ev->usage == 0x7004c)
        kbd->del = ev->value != 0;
    return !armed && kbd->keys.lctrl && kbd->keys.lalt && kbd->del;
}

static void forget_keys(struct keyboard *kbd) {
    struct key_event discarded[2 * KEY_BATCH];
    for (unsigned i = 0; i < 128 && poll_keys(kbd, discarded) > 0; ++i) {}
    lw_keys_init(&kbd->keys);
    kbd->del = false;
}

extern int64_t nomad_spawn_terminal(const char *path, char *const argv[], const char *const envp[], uint64_t sender);
extern int64_t nomad_spawn_pad(const char *path, char *const argv[], const char *const envp[], uint64_t sender);
extern int nomad_set_fs_session(uint64_t fs_cap);
/* libposix's event-loop waits: a live child arms a wake on the handle. */
extern int64_t nomad_waitpid_arm(int64_t pid, int *status);
extern int64_t nomad_wait_handle(void);

/* Each console session (a terminal or a pad) gets its own badge. */
static uint64_t session_badge;

/* --- The session after LOGON -------------------------------------------- */

struct shell {
    struct screen *sc;
    struct lw_term term;
    struct pad pad;
    struct nsh sh;
    char line[NSH_LINE_MAX];
    size_t len;
    char prompt[64];
    const char *user;
    struct keyboard *kbd;
    bool logoff;
};

static void shell_prompt(struct shell *s) {
    snprintf(s->prompt, sizeof s->prompt, "%s:%s $ ", s->user, s->sh.wd);
    lw_draw_prompt_panel(&s->sc->back, s->prompt, s->line, s->len);
    int top = lw_prompt_panel_top(&s->sc->back);
    present(s->sc, top, s->sc->back.height);
}

static void shell_present(struct shell *s) {
    int lo, hi;
    if (lw_term_take_dirty(&s->term, &lo, &hi))
        present(s->sc, lo, hi);
}

static void shell_header(struct shell *s) {
    struct lw_clock c;
    now(&c);
    gfx_fill(&s->sc->back, (struct gfx_rect){0, 0, s->sc->back.width, s->term.top}, 0x000000);
    lw_draw_header(&s->sc->back, &c);
    present(s->sc, 0, s->term.top);
}

/* A ported program in the compat window: the whole screen is its VT
 * grid (proto/term.nidl) until it exits. */
/* The environment a started program gets: PWD and PATH from the shell's
 * wd and search list, then the session environment (env; USER and HOME
 * are set at login), then `extra` (words the session did not set
 * itself). The words point into s->sh and the two buffers. */
#define ENV_WORDS (NSH_ENV_MAX + 8)
static void child_env(struct shell *s, const char *envp[ENV_WORDS], char wd[NSH_PATH_MAX + 4],
                      char search[NSH_PATH_DIRS * (NSH_PATH_MAX + 1) + 8], const char *const *extra) {
    int n = 0;
    snprintf(wd, NSH_PATH_MAX + 4, "PWD=%s", s->sh.wd);
    envp[n++] = wd;
    if (nsh_path_env(&s->sh, search, NSH_PATH_DIRS * (NSH_PATH_MAX + 1) + 8) == 0)
        envp[n++] = search;
    for (int i = 0; i < s->sh.env_n; i++)
        envp[n++] = s->sh.env[i];
    for (; extra && *extra && n < ENV_WORDS - 1; extra++) {
        size_t nl = (size_t)(strchr(*extra, '=') - *extra);
        char name[32];
        if (nl >= sizeof name)
            continue;
        memcpy(name, *extra, nl);
        name[nl] = 0;
        if (!nsh_env_get(&s->sh, name))
            envp[n++] = *extra;
    }
    envp[n] = nullptr;
}

static int run_compat(struct shell *s, const char *path, char *const argv[]) {
    struct gfx_surface shell_surface = s->sc->back;
    uint32_t *pixels = malloc((size_t)shell_surface.width * (size_t)shell_surface.height * sizeof *pixels);
    if (!pixels)
        return 1;
    struct lw_terminal *term = lw_terminal_create(&s->sc->back, ++session_badge);
    if (!term) {
        free(pixels);
        return 1;
    }
    int64_t sender = lw_terminal_sender(term);
    (void)lw_terminal_watch(term, &s->kbd->waiter, WAKE_SESSION);
    static char wd[NSH_PATH_MAX + 4], search[NSH_PATH_DIRS * (NSH_PATH_MAX + 1) + 8];
    const char *env[ENV_WORDS];
    child_env(s, env, wd, search, (const char *const[]){"TERM=ansi", "HOME=/tmp", nullptr});
    int64_t pid = sender < 0 ? -1 : nomad_spawn_terminal(path, argv, env, (uint64_t)sender);
    if (pid < 0) {
        char error[32];
        snprintf(error, sizeof error, "lwsyslogin: spawn error=%d", (int)-pid);
        nm_log(error);
        lw_terminal_destroy(term);
        free(pixels);
        return -1;
    }
    nm_log("lwsyslogin: child started");
    s->sc->back.base = pixels;

    int status = 0;
    for (;;) {
        lw_terminal_service(term);
        if (lw_terminal_draw(term, &s->sc->back))
            present(s->sc, 0, s->sc->back.height);
        struct key_event events[2 * KEY_BATCH];
        size_t n = poll_keys(s->kbd, events);
        for (size_t i = 0; i < n && !s->logoff; ++i) {
            const struct nm_input_event *ev = &events[i].raw;
            if (events[i].reserved) {
                s->logoff = secure_attention(s->kbd, ev);
                if (s->logoff)
                    (void)kill((pid_t)pid, SIGKILL);
                continue;
            }
            uint32_t cp = lw_keys_layout(&s->kbd->keys, ev->usage, ev->value);
            if ((ev->usage >> 16) == 7) {
                const struct nm_term_term_event key = {
                    .time_ns = ev->time_ns, .kind = NM_TERM_EVENT_KEY,
                    .mods = lw_keys_modifiers(&s->kbd->keys), .usage = ev->usage,
                    .codepoint = cp, .value = ev->value,
                };
                lw_terminal_key(term, &key);
            }
        }
        if (nomad_waitpid_arm(pid, &status) != 0)
            break;
        if (n == 0)
            wait_events(s->kbd, lw_terminal_next_ms(term));
    }
    lw_terminal_destroy(term);
    forget_keys(s->kbd);
    s->sc->back = shell_surface;
    free(pixels);
    if (!s->logoff)
        present(s->sc, 0, s->sc->back.height);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (status & 0x7f);
}


/* A native program: its records go to the transcript through a pad
 * session (proto/pad.nidl), the shell's input line waits. Ctrl+C ends
 * the program; the secure attention keys end the whole session. */
static int run_native(struct shell *s, const char *path, char *const argv[]) {
    struct lw_padhost *host = lw_padhost_create(++session_badge);
    if (!host) {
        pad_text(&s->pad, PAD_ERROR, "nsh: no resources for a pad session");
        return 1;
    }
    int64_t sender = lw_padhost_sender(host);
    (void)lw_padhost_watch(host, &s->kbd->waiter, WAKE_SESSION);
    static char wd[NSH_PATH_MAX + 4], search[NSH_PATH_DIRS * (NSH_PATH_MAX + 1) + 8];
    const char *env[ENV_WORDS];
    child_env(s, env, wd, search, nullptr);
    int64_t pid = sender < 0 ? -1 : nomad_spawn_pad(path, argv, env, (uint64_t)sender);
    if (pid < 0) {
        lw_padhost_destroy(host, &s->pad);
        if (pid == -2) { /* ENOENT */
            shell_present(s);
            return -1;
        }
        if (pid == -8) /* ENOEXEC: no manifest fork (nomad.manifest), or a bad one */
            pad_text(&s->pad, PAD_ERROR, "nsh: %s: not a program (no valid manifest)", argv[0]);
        else
            pad_text(&s->pad, PAD_ERROR, "nsh: %s: cannot start (error %d)", argv[0], (int)-pid);
        shell_present(s);
        return 126;
    }
    /* The input panel shows who holds the console meanwhile: the
     * keyboard belongs to the program until it returns (keys typed now
     * are dropped, never replayed into the next command line). */
    snprintf(s->prompt, sizeof s->prompt, "running %s - Ctrl+C stops", argv[0]);
    lw_draw_prompt_panel(&s->sc->back, s->prompt, "", 0);
    present(s->sc, lw_prompt_panel_top(&s->sc->back), s->sc->back.height);

    int status = 0;
    bool interrupted = false;
    for (;;) {
        lw_padhost_service(host, &s->pad);
        shell_present(s);
        struct key_event events[2 * KEY_BATCH];
        size_t n = poll_keys(s->kbd, events);
        for (size_t i = 0; i < n && !s->logoff; ++i) {
            if (events[i].reserved) {
                s->logoff = secure_attention(s->kbd, &events[i].raw);
                if (s->logoff)
                    (void)kill((pid_t)pid, SIGKILL);
                continue;
            }
            uint32_t cp;
            if (lw_keys_feed(&s->kbd->keys, events[i].raw.usage, events[i].raw.value, &cp) == LW_K_CANCEL &&
                !interrupted) {
                interrupted = true;
                (void)kill((pid_t)pid, SIGKILL);
            }
        }
        if (nomad_waitpid_arm(pid, &status) != 0)
            break;
        if (n == 0)
            wait_events(s->kbd, IDLE_MS);
    }
    lw_padhost_destroy(host, &s->pad);
    if (interrupted)
        pad_text(&s->pad, PAD_DIM, "^C");
    shell_present(s);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (status & 0x7f);
}

/* nsh's hook. A bare name is looked up in the shell's search list (the
 * path builtin; /system/binaries by default); a name with '/' is a path
 * from the working directory. "!name" runs a ported program in
 * the compat window (SHELL.md §6), and nethack is one by name. */
static int run_external(void *ctx, struct nsh *sh, const struct nsh_pipeline *p) {
    struct shell *s = ctx;
    if (p->stages != 1) {
        pad_text(sh->out, PAD_ERROR, "nsh: pipelines of programs are not supported yet");
        return 2;
    }
    char *argv[NSH_MAX_ARGS + 1];
    memcpy(argv, p->cmd[0].argv, sizeof argv);
    const char *name = argv[0];
    bool compat = name[0] == '!';
    if (compat)
        name++;
    char *typed = (char *)name; /* the child's argv[0], without '!' */
    if (!strcmp(name, "nethack") || !strcmp(name, "/games/nethack")) {
        compat = true;
        name = "/games/nethack/nethack";
    }
    if (!name[0])
        return -1;
    char path[NSH_PATH_MAX];
    if (nsh_resolve(sh, name, path, sizeof path) != 0)
        return -1;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;
    argv[0] = typed;
    return compat ? run_compat(s, path, argv) : run_native(s, path, argv);
}

/* source's reader: the whole file, ISO C stdio. */
static long read_text(void *ctx, const char *path, char *buf, size_t n) {
    (void)ctx;
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    size_t got = fread(buf, 1, n - 1, f);
    bool bad = ferror(f) != 0;
    fclose(f);
    return bad ? -1 : (long)got;
}

/* The login scripts: the system's for every session, then the user's
 * own; both optional. They see USER and HOME already set. */
#define SYSTEM_SESSION_SCRIPT "/system/configs/session.nsh"
#define USER_SESSION_SCRIPT "session.nsh"

static bool is_dir(void *ctx, const char *path);

static void login_scripts(struct shell *s) {
    char home[NSH_PATH_MAX];
    snprintf(home, sizeof home, "/home/%s", s->user);
    (void)nsh_env_set(&s->sh, "USER", s->user);
    (void)nsh_env_set(&s->sh, "HOME", is_dir(s, home) ? home : "/tmp");
    nsh_source(&s->sh, SYSTEM_SESSION_SCRIPT, true);
    char mine[NSH_PATH_MAX];
    if (snprintf(mine, sizeof mine, "%s/%s", home, USER_SESSION_SCRIPT) < (int)sizeof mine)
        nsh_source(&s->sh, mine, true);
    s->sh.status = 0;
}

/* The search list's test: a regular file. */
static bool is_file(void *ctx, const char *path) {
    (void)ctx;
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* wd: only into directories that exist. */
static bool is_dir(void *ctx, const char *path) {
    (void)ctx;
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* kill: srv-exec stops only the programs this session launched (KILL
 * is scoped to the launching door's brand). Straight over the psrv door,
 * no libposix. */
static int kill_program(void *ctx, long pid) {
    (void)ctx;
    struct nm_pm pm;
    if (nm_pm_open(&pm, PM_SESSION_VA) != 0)
        return -1;
    uint64_t reply[2];
    int64_t status = nm_pm_call(&pm, NM_PM_OP_KILL, (uint64_t)pid, 0, reply);
    nm_pm_close(&pm);
    return status == 0 ? 0 : -1;
}

/* sigp's hook: PM_OP_SIGNAL over the same door and the same brand scope. */
static int signal_program(void *ctx, long pid, int sig) {
    (void)ctx;
    struct nm_pm pm;
    if (nm_pm_open(&pm, PM_SESSION_VA) != 0)
        return -1;
    uint64_t reply[2];
    int64_t status = nm_pm_call(&pm, NM_PM_OP_SIGNAL, (uint64_t)pid, (uint64_t)sig, reply);
    nm_pm_close(&pm);
    return status == 0 ? 0 : -1;
}

/* Returns when the user leaves the shell ("exit"). */
static void run_shell(struct screen *sc, struct keyboard *kbd, const char *user) {
    static struct shell s;
    s = (struct shell){.sc = sc, .user = user, .kbd = kbd};
    gfx_fill(&sc->back, (struct gfx_rect){0, 0, sc->back.width, sc->back.height}, 0x000000);
    struct lw_clock c;
    now(&c);
    int top = lw_draw_header(&sc->back, &c) + 8;
    uint32_t *work = malloc((size_t)sc->back.width * (size_t)(sc->back.height - top) * sizeof(uint32_t));
    if (!work)
        die("lwsyslogin: no memory");
    lw_term_init(&s.term, &sc->back, work, top, lw_prompt_panel_top(&sc->back) - 8);
    s.term.pal = &lw_console_palette;
    pad_open_records(&s.pad, lw_term_records(&s.term));
    nsh_init(&s.sh, &s.pad,
             (struct nsh_ops){.run = run_external,
                              .is_dir = is_dir,
                              .ctx = &s,
                              .kill = kill_program,
                              .signal = signal_program,
                              .is_file = is_file,
                              .read_text = read_text});
    present(sc, 0, sc->back.height);
    login_scripts(&s);
    pad_text(&s.pad, PAD_STRONG, "welcome, %s. Try help, ld, path, env, tasks, load or nethack.", user);
    shell_prompt(&s);
    shell_present(&s);

    int last_min = c.min;
    struct key_event ev[2 * KEY_BATCH];
    for (;;) {
        size_t n = poll_keys(kbd, ev);
        if (n == 0) {
            wait_events(kbd, IDLE_MS);
            now(&c);
            if (c.min != last_min) {
                last_min = c.min;
                shell_header(&s);
            }
            continue;
        }
        bool changed = false;
        for (size_t i = 0; i < n; i++) {
            if (ev[i].raw.flags & 2u) {
                lw_keys_init(&kbd->keys);
                kbd->del = false;
            }
            if (ev[i].reserved) {
                if (secure_attention(kbd, &ev[i].raw)) {
                    free(work);
                    return;
                }
                continue;
            }
            uint32_t cp;
            switch (lw_keys_feed(&kbd->keys, ev[i].raw.usage, ev[i].raw.value, &cp)) {
            case LW_K_CHAR:
                if (s.len + 1 < sizeof s.line) {
                    s.line[s.len++] = (char)cp;
                    s.line[s.len] = 0;
                    changed = true;
                }
                break;
            case LW_K_BACKSPACE:
                if (s.len > 0) {
                    s.line[--s.len] = 0;
                    changed = true;
                }
                break;
            case LW_K_KILL_LINE:
            case LW_K_CANCEL:
                s.len = 0;
                s.line[0] = 0;
                changed = true;
                break;
            case LW_K_CLEAR:
                lw_term_clear(&s.term);
                changed = true;
                break;
            case LW_K_ENTER: {
                char echo[sizeof s.prompt + sizeof s.line];
                snprintf(echo, sizeof echo, "%s%s", s.prompt, s.line);
                /* The input row becomes the echo record. */
                lw_term_text(&s.term, PAD_DIM, echo);
                nsh_line(&s.sh, s.line);
                s.len = 0;
                s.line[0] = 0;
                if (s.sh.exit_requested || s.logoff) {
                    free(work);
                    return;
                }
                changed = true;
                break;
            }
            default:
                break;
            }
        }
        if (changed) {
            shell_prompt(&s);
            shell_present(&s);
        }
    }
}

/* --- The login ---------------------------------------------------------- */

int main(void) {
    static struct screen sc;
    open_screen(&sc);

    struct lw_clock c;
    now(&c);
    static struct lw_login login;
    lw_login_init(&login);
    lw_draw_screen(&sc.back, &login, &c);
    present(&sc, 0, sc.back.height);
    nm_log("lwsyslogin: screen up");

    /* seat0: srv-input may still be claiming its drivers; retry. */
    const struct nm_entry *admin = nm_tranche_find(NM_ROLE_SERVICE, ROLE_ADMIN, 0);
    const struct nm_entry *own0 = nm_tranche_find(NM_ROLE_SERVICE, ROLE_OWNER, 0);
    const struct nm_entry *own1 = nm_tranche_find(NM_ROLE_SERVICE, ROLE_OWNER, 1);
    if (!admin || !own0 || !own1)
        die("lwsyslogin: no input grants");
    static struct keyboard kbd;
    int rc = nm_seat_open(&kbd.owner, admin->handle, own0->handle, own1->handle, SESSION_VA, RING_VA);
    if (rc != 0) {
        char msg[32];
        snprintf(msg, sizeof msg, "lwsyslogin: seat0 refused %d", rc);
        die(msg);
    }
    const struct nm_entry *sas = nm_tranche_find(NM_ROLE_SERVICE, NM_INPUT_ROLE_SAS, 0);
    if (!sas || nm_seat_subscribe(&kbd.sas, sas->handle, SESSION_VA + 0x20000, SAS_RING_VA) != 0)
        die("lwsyslogin: no SAS subscription");
    /* One handle for everything: libposix's own wake handle when it has
     * one (armed child waits ring it), else a fresh one. */
    int64_t wake = nomad_wait_handle();
    if (wake >= 0)
        kbd.waiter.sync = (uint64_t)wake;
    else if (nm_waiter_init(&kbd.waiter) != 0)
        die("lwsyslogin: no sleep handle");
    if (nm_seat_wake(&kbd.owner, &kbd.waiter, WAKE_KEYS) != 0 || nm_seat_wake(&kbd.sas, &kbd.waiter, WAKE_SAS) != 0)
        nm_log("lwsyslogin: no input wake lane, keys wait for the idle tick");
    const struct nm_entry *auth_e = nm_tranche_find(NM_ROLE_SERVICE, AUTH_BRAND, 0);
    static struct nm_session auth;
    if (!auth_e || nm_session_open(&auth, auth_e->handle, SESSION_VA + 0x10000) != 0)
        die("lwsyslogin: no auth session");
    nm_log("lwsyslogin: seat0 + auth up");
    (void)mkdir("/tmp/nethack", 0700);
    (void)mkdir("/tmp/nethack/save", 0700);

    lw_keys_init(&kbd.keys);
    int last_min = c.min;
    struct key_event ev[2 * KEY_BATCH];
    for (;;) {
        size_t n = poll_keys(&kbd, ev);
        bool redraw = false;
        if (n == 0) {
            wait_events(&kbd, IDLE_MS);
            now(&c);
            if (c.min != last_min) {
                last_min = c.min;
                redraw = true;
            }
        }
        for (size_t i = 0; i < n; i++) {
            if (ev[i].raw.flags & 2u) {
                lw_keys_init(&kbd.keys);
                kbd.del = false;
            }
            if (ev[i].reserved) {
                (void)secure_attention(&kbd, &ev[i].raw);
                continue;
            }
            uint32_t cp = 0;
            enum lw_key key;
            switch (lw_keys_feed(&kbd.keys, ev[i].raw.usage, ev[i].raw.value, &cp)) {
            case LW_K_CHAR:
                key = LW_KEY_CHAR;
                break;
            case LW_K_ENTER:
                key = LW_KEY_ENTER;
                break;
            case LW_K_BACKSPACE:
                key = LW_KEY_BACKSPACE;
                break;
            case LW_K_ESCAPE:
            case LW_K_CANCEL:
                key = LW_KEY_ESCAPE;
                break;
            default:
                continue;
            }
            enum lw_action act = lw_login_key(&login, key, cp);
            if (act == LW_NONE)
                continue;
            redraw = true;
            if (act != LW_SUBMIT)
                continue;
            /* Show "busy" before the call. */
            lw_draw_screen(&sc.back, &login, &c);
            present(&sc, 0, sc.back.height);
            char user[LW_LOGIN_MAX + 1];
            memcpy(user, login.login, login.login_len + 1);
            uint64_t session = 0;
            uint64_t user_fs_cap = NM_VOID_CAP;
            int64_t status = nm_auth_logon_fs(&auth, login.login, login.pass, login.pass_len, SCRATCH_VA, &session, &user_fs_cap);
            lw_login_wipe(&login);
            bool ok = status == 0;
            nm_log(ok ? "lwsyslogin: logon ok" : "lwsyslogin: logon refused");
            lw_login_result(&login, ok);
            if (ok) {
                if (user_fs_cap != NM_VOID_CAP) {
                    if (nomad_set_fs_session(user_fs_cap) != 0)
                        nm_log("lwsyslogin: user fs session switch failed");
                }
                run_shell(&sc, &kbd, user);
                if (user_fs_cap != NM_VOID_CAP) {
                    (void)nomad_set_fs_session(0);
                    nomad_cap_destroy(user_fs_cap);
                }
                forget_keys(&kbd);
                i = n;
                /* LOGOFF: [op 3, tag, session, 0]. */
                uint64_t data[4] = {3, 4, session, 0}, caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP},
                         reply[4];
                (void)nm_session_call(&auth, data, caps, nullptr, reply, nullptr);
                lw_login_init(&login);
            } else if (user_fs_cap != NM_VOID_CAP) {
                nomad_cap_destroy(user_fs_cap);
            }
            now(&c);
        }
        if (redraw) {
            lw_draw_screen(&sc.back, &login, &c);
            present(&sc, 0, sc.back.height);
        }
    }
}
