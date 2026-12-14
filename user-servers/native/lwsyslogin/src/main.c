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
#include <nomad/padwire.h>
#include <nomad/proto/input.h>
#include <nomad/proto/pad.h>
#include <nomad/proto/term.h>
#include <nomad/proto/users.h>
#include <errno.h>
#include <signal.h>
#include <sys/mount.h>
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
#define LOG_VA UINT64_C(0x623000000000)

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

/* --- The system log on the login screen ------------------------------- */

/* The kernel's log ring (srv-log's layout: header page — magic
 * "NOMADLOG", data capacity, head = bytes ever written — then the data).
 * The login screen shows its tail in the empty middle, so a machine with
 * no serial and no writable stick still shows why a driver is missing. */
struct klog {
    const volatile uint8_t *data;
    const volatile uint64_t *head;
    uint64_t cap, shown;
};
static struct klog klog;

static void klog_open(void) {
    const struct nm_entry *e = nm_tranche_find(NM_ROLE_LOG, 0, 0);
    if (!e || nm_map_ro(e->handle, LOG_VA) < 0)
        return;
    const volatile uint64_t *h = (const volatile uint64_t *)(uintptr_t)LOG_VA;
    if (h[0] != 0x474f4c44414d4f4eull /* "NOMADLOG" */ || h[1] == 0 || 4096 + h[1] > e->aux * 4096)
        return;
    klog = (struct klog){(const volatile uint8_t *)(uintptr_t)(LOG_VA + 4096), &h[2], h[1], 0};
}

/* The lines the login screen shows: the drivers', the device manager's,
 * the file system's, input's and init's (ACPI, DMA and IOMMU chatter
 * would push them off the screen). */
static bool klog_wanted(const char *line, size_t len) {
    /* srv-input's claim rounds end on "no such instance": no news. */
    if (len >= 18 && memcmp(line, "dev: refuse select", 18) == 0)
        return false;
    static const char *const keep[] = {"usb", "dev: d", "dev: m", "dev: a", "dev: r", "dev: s", "dev: n",
                                       "drv-", "fs:", "inp:", "ps2", "init:", "log: f", "log: w", "nomad kernel: panic",
                                       "amdvi", "nomad kernel: iommu", "tmr:"};
    for (size_t i = 0; i < sizeof keep / sizeof keep[0]; i++) {
        size_t n = strlen(keep[i]);
        if (len >= n && memcmp(line, keep[i], n) == 0)
            return true;
    }
    return false;
}

/* Copies the ring's bytes [from, to) into `out` (printable, clipped). */
static size_t klog_line(uint64_t from, uint64_t to, char *out, size_t cap) {
    size_t n = 0;
    for (uint64_t at = from; at < to && n < cap; at++) {
        uint8_t ch = klog.data[at % klog.cap];
        out[n++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '.';
    }
    return n;
}

/* Draws the last wanted lines into rows top..bottom of the back buffer. */
static void klog_draw(struct gfx_surface *s, int top, int bottom) {
    if (!klog.data)
        return;
    uint64_t head = __atomic_load_n(klog.head, __ATOMIC_ACQUIRE);
    klog.shown = head;
    int rows = (bottom - top) / GFX_CELL_H;
    if (rows <= 0)
        return;
    if (rows > 128)
        rows = 128;
    int cols = (s->width - 16) / GFX_CELL_W;
    if (cols > 255)
        cols = 255;
    /* Walk back line by line, keeping the wanted ones, newest first. */
    uint64_t oldest = head > klog.cap ? head - klog.cap : 0;
    uint64_t starts[128], ends[128];
    int found = 0;
    uint64_t end = head;
    while (end > oldest && found < rows) {
        uint64_t start = end;
        while (start > oldest && klog.data[(start - 1) % klog.cap] != '\n')
            start--;
        char line[255];
        size_t len = klog_line(start, end, line, sizeof line);
        if (len > 0 && klog_wanted(line, len)) {
            starts[found] = start;
            ends[found] = end;
            found++;
        }
        if (start == oldest)
            break;
        end = start - 1; /* skip the newline */
    }
    gfx_fill(s, (struct gfx_rect){0, top, s->width, bottom - top}, 0x000000);
    int y = top;
    for (int i = found - 1; i >= 0; i--) {
        char line[255];
        size_t len = klog_line(starts[i], ends[i], line, (size_t)cols);
        gfx_text(s, 8, y, line, len, 0x909090, GFX_TRANSPARENT, 8 + cols * GFX_CELL_W);
        y += GFX_CELL_H;
    }
}

/* The login screen's log area: below the header, above the message
 * line over the login panel. */
static void login_log(struct gfx_surface *s) {
    const int top = 8 + GFX_CELL_H + 15 + 4 + 8;
    const int bottom = lw_prompt_panel_top(s) - 16 - GFX_CELL_H;
    klog_draw(s, top, bottom);
}

static bool klog_changed(void) {
    return klog.data && __atomic_load_n(klog.head, __ATOMIC_ACQUIRE) != klog.shown;
}

/* --- The heartbeat ------------------------------------------------------ */

/* Moves the header's dots every LW_HEARTBEAT_MS. Every loop that waits
 * calls it, so the dots stop only if the system (the kernel's timer, the
 * scheduler, this task) stops. The keyboard is a separate path: dots
 * moving while keys do nothing means input, not a hang. */
static int64_t beat_at;
static unsigned beat_phase;

static void heartbeat(struct screen *sc) {
    int64_t ns = nomad_time_realtime();
    if (ns - beat_at < (int64_t)LW_HEARTBEAT_MS * 1000000 && ns >= beat_at)
        return;
    beat_at = ns;
    int lo, hi;
    lw_draw_heartbeat(&sc->back, ++beat_phase, &lo, &hi);
    present(sc, lo, hi);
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
    /* SRV.Auth's account events (USERS WATCH), 0 when refused, and the
     * user whose session the shell runs. */
    struct nm_session *auth;
    uint64_t accounts;
    uint64_t session_id, next_session_check;
};

/* Wake bits on the waiter (a child's death rings it with its pid). */
#define WAKE_KEYS 1u
#define WAKE_SAS 2u
#define WAKE_SESSION 4u
#define WAKE_ACCOUNTS 8u
/* The safety net: no source is polled, but a lost wake costs at most
 * this long; the clock's minute and the heartbeat also ride it. */
#define IDLE_MS LW_HEARTBEAT_MS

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

/* One call on the auth door without caps: the status word, or -1. */
static int64_t auth_call(struct nm_session *auth, uint64_t op, uint64_t a, uint64_t notify, uint64_t *word) {
    uint64_t data[4] = {op, 4, a, 0}, caps[4] = {notify, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP}, reply[4];
    if (nm_session_call(auth, data, caps, nullptr, reply, nullptr) != 0 || reply[0] != data[1])
        return -1;
    if (word)
        *word = reply[2];
    return (int64_t)reply[1];
}

static void watch_accounts(struct keyboard *kbd, struct nm_session *auth) {
    kbd->auth = auth;
    int64_t chan = nomad_ipc_channel_create(16);
    int64_t notify = chan < 0 ? -1
        : nomad_cap_mint((uint64_t)chan, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    if (notify < 0 || nm_waiter_watch(&kbd->waiter, (uint64_t)chan, 1, WAKE_ACCOUNTS) < 0 ||
        auth_call(auth, NM_USERS_OP_WATCH, 0, (uint64_t)notify, nullptr) != NM_USERS_OK) {
        nm_log("lwsyslogin: polling session status");
        return;
    }
    kbd->accounts = (uint64_t)chan;
}

/* Whether the user's session was ended from outside (the account was
 * locked, removed or given a new password). Checks on events and periodically if a wake was lost. */
static bool session_ended(struct keyboard *kbd) {
    uint64_t ticks = (uint64_t)nomad_time_now();
    if (!(kbd->accounts && nm_drain(kbd->accounts) > 0) && ticks < kbd->next_session_check)
        return false;
    kbd->next_session_check = ticks + (uint64_t)nomad_time_freq() * 5;
    return auth_call(kbd->auth, NM_AUTH_OP_SESSION_LIVE, kbd->session_id, NM_VOID_CAP, nullptr) == NM_AUTH_E_NO_SESSION;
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
    bool ended; /* logoff, because the account's session was ended */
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
    beat_at = 0; /* the header was redrawn: put the dots back now */
    heartbeat(s->sc);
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

/* The session ends under a running program: it goes first. */
static void check_session(struct shell *s, int64_t pid) {
    if (s->logoff || !session_ended(s->kbd))
        return;
    s->logoff = s->ended = true;
    if (pid > 0)
        (void)kill((pid_t)pid, SIGKILL);
}

/* Why a program did not start: nsh's exit status, -1 for "not found". */
static int not_started(struct shell *s, const char *name, int64_t error) {
    if (error == -2) /* ENOENT */
        return -1;
    if (error == -1) /* EPERM: the user's rights are the launch's ceiling */
        pad_text(&s->pad, PAD_ERROR, "nsh: %s: denied, the account does not hold a service it needs", name);
    else if (error == -8) /* ENOEXEC: no manifest fork (nomad.manifest), or a bad one */
        pad_text(&s->pad, PAD_ERROR, "nsh: %s: not a program (no valid manifest)", name);
    else
        pad_text(&s->pad, PAD_ERROR, "nsh: %s: cannot start (error %d)", name, (int)-error);
    return 126;
}

static int run_compat(struct shell *s, const char *path, char *const argv[]) {
    struct gfx_surface shell_surface = s->sc->back;
    uint32_t *pixels = malloc((size_t)shell_surface.width * (size_t)shell_surface.height * sizeof *pixels);
    if (!pixels) {
        pad_text(&s->pad, PAD_ERROR, "nsh: no memory for the terminal screen");
        return 1;
    }
    struct lw_terminal *term = lw_terminal_create(&s->sc->back, ++session_badge);
    if (!term) {
        pad_text(&s->pad, PAD_ERROR, "nsh: no resources for a terminal session");
        free(pixels);
        return 1;
    }
    int64_t sender = lw_terminal_sender(term);
    (void)lw_terminal_watch(term, &s->kbd->waiter, WAKE_SESSION);
    static char wd[NSH_PATH_MAX + 4], search[NSH_PATH_DIRS * (NSH_PATH_MAX + 1) + 8];
    const char *env[ENV_WORDS];
    child_env(s, env, wd, search, (const char *const[]){"TERM=linux", "HOME=/tmp", nullptr});
    int64_t pid = sender < 0 ? -12 : nomad_spawn_terminal(path, argv, env, (uint64_t)sender);
    if (pid < 0) {
        char error[32];
        snprintf(error, sizeof error, "lwsyslogin: spawn error=%d", (int)-pid);
        nm_log(error);
        lw_terminal_destroy(term);
        free(pixels);
        return not_started(s, argv[0], pid);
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
        check_session(s, pid);
        if (nomad_waitpid_arm(pid, &status) != 0)
            break;
        if (n == 0)
            wait_events(s->kbd, lw_terminal_next_ms(term));
    }
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (status & 0x7f);
    if (code && !s->logoff) {
        /* A failed program's last screen stays up until a key: its
         * message is there. */
        char line[48];
        snprintf(line, sizeof line, "lwsyslogin: child status=%d", code);
        nm_log(line);
        lw_terminal_service(term);
        if (lw_terminal_draw(term, &s->sc->back))
            present(s->sc, 0, s->sc->back.height);
        for (bool held = true; held && !s->logoff;) {
            struct key_event events[2 * KEY_BATCH];
            size_t n = poll_keys(s->kbd, events);
            for (size_t i = 0; i < n; ++i) {
                if (events[i].reserved)
                    s->logoff = secure_attention(s->kbd, &events[i].raw);
                else if ((events[i].raw.usage >> 16) == 7 && events[i].raw.value == 1)
                    held = false;
            }
            check_session(s, 0);
            if (n == 0)
                wait_events(s->kbd, IDLE_MS);
        }
    }
    lw_terminal_destroy(term);
    forget_keys(s->kbd);
    s->sc->back = shell_surface;
    free(pixels);
    if (!s->logoff)
        present(s->sc, 0, s->sc->back.height);
    return code;
}


/* The input panel while a native program runs: who holds the console,
 * or the program's question. Its name stands before the question, so a
 * program cannot pass for the system asking. */
static void program_panel(struct shell *s, const char *name, const char *question, const char *text, size_t n) {
    char line[PAD_PROMPT_MAX + 48];
    if (question)
        snprintf(line, sizeof line, "[%.40s] %s", name, question);
    else
        snprintf(line, sizeof line, "running %.80s - Ctrl+C stops", name);
    lw_draw_prompt_panel(&s->sc->back, line, text, n);
    present(s->sc, lw_prompt_panel_top(&s->sc->back), s->sc->back.height);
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
    int64_t pid = sender < 0 ? -12 : nomad_spawn_pad(path, argv, env, (uint64_t)sender);
    if (pid < 0) {
        lw_padhost_destroy(host, &s->pad);
        int rc = not_started(s, argv[0], pid);
        shell_present(s);
        return rc;
    }
    /* The input panel shows who holds the console meanwhile: the
     * keyboard belongs to the program until it returns (keys typed now
     * are dropped, never replayed into the next command line). */
    program_panel(s, argv[0], nullptr, "", 0);

    int status = 0;
    bool interrupted = false;
    /* The line the program asked for (pad_console_ask). */
    char answer[NM_PAD_ANSWER_MAX + 1] = {0};
    size_t answer_len = 0;
    bool asked = false;
    for (;;) {
        lw_padhost_service(host, &s->pad);
        shell_present(s);
        bool secret;
        const char *question = lw_padhost_asking(host, &secret);
        if (question && !asked)
            program_panel(s, argv[0], question, "", 0);
        asked = question != nullptr;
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
            enum lw_keycode key = lw_keys_feed(&s->kbd->keys, events[i].raw.usage, events[i].raw.value, &cp);
            if (key == LW_K_CANCEL && !interrupted) {
                interrupted = true;
                (void)kill((pid_t)pid, SIGKILL);
            }
            if (!question || interrupted)
                continue;
            bool done = key == LW_K_ENTER || key == LW_K_ESCAPE;
            if (done) {
                lw_padhost_answer(host, &s->pad, key == LW_K_ENTER ? answer : nullptr, answer_len);
                asked = false;
                question = nullptr;
            } else if (key == LW_K_CHAR) {
                (void)lw_text_append(answer, &answer_len, NM_PAD_ANSWER_MAX, cp);
            } else if (key == LW_K_BACKSPACE) {
                lw_text_erase(answer, &answer_len);
            }
            if (done || key == LW_K_KILL_LINE) {
                memset_explicit(answer, 0, sizeof answer);
                answer_len = 0;
            }
            program_panel(s, argv[0], question, secret ? "" : answer, secret ? 0 : answer_len);
        }
        check_session(s, pid);
        if (nomad_waitpid_arm(pid, &status) != 0)
            break;
        if (n == 0)
            wait_events(s->kbd, IDLE_MS);
        heartbeat(s->sc);
    }
    memset_explicit(answer, 0, sizeof answer);
    lw_padhost_destroy(host, &s->pad);
    if (interrupted)
        pad_text(&s->pad, PAD_DIM, "^C");
    shell_present(s);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (status & 0x7f);
}

/* nsh's hook. A bare name is looked up in the shell's search list (the
 * path builtin; /system/binaries by default); a name with '/' is a path
 * from the working directory. "!name" runs a ported program in
 * the terminal window (SHELL.md §6). The bundled fullscreen tools use
 * that window even when launched without '!'. */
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
    if (!strcmp(path, "/apps/jove/jove") ||
        !strcmp(path, "/apps/lynx/lynx") ||
        !strcmp(path, "/system/binaries/visuedit") ||
        !strcmp(path, "/system/binaries/policyedit") ||
        !strcmp(path, "/system/binaries/vistaskmgr"))
        compat = true;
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

static int bind_mount(void *ctx, const char *source, const char *target) {
    (void)ctx;
    int rc = source ? mount(source, target, nullptr, MS_BIND, nullptr) : umount(target);
    return rc == 0 ? 0 : errno;
}

/* Keep the shell pixels private until this account proves its password. */
static void lock_screen(struct shell *s) {
    struct gfx_surface *back = &s->sc->back;
    uint32_t *shell_pixels = back->base;
    uint32_t *locked = calloc(back->pitch * (size_t)back->height, sizeof *locked);
    if (!locked) {
        s->logoff = true;
        return;
    }
    back->base = locked;
    struct lw_login form = {0};
    strncpy(form.login, s->user, sizeof form.login - 1);
    form.login_len = strlen(form.login);
    strcpy(form.msg, "Screen locked. Enter your password to resume.");
    form.field = LW_FIELD_PASSWORD;
    forget_keys(s->kbd);
    bool resume = false;
    while (!resume && !s->logoff) {
        struct lw_clock clock;
        now(&clock);
        lw_draw_screen(back, &form, &clock);
        present(s->sc, 0, back->height);
        struct key_event keys[2 * KEY_BATCH];
        size_t count = poll_keys(s->kbd, keys);
        check_session(s, 0);
        if (!count && !s->logoff)
            wait_events(s->kbd, IDLE_MS);
        for (size_t i = 0; i < count && !resume && !s->logoff; ++i) {
            if (keys[i].reserved) {
                s->logoff = secure_attention(s->kbd, &keys[i].raw);
                continue;
            }
            uint32_t cp;
            switch (lw_keys_feed(&s->kbd->keys, keys[i].raw.usage, keys[i].raw.value, &cp)) {
            case LW_K_CHAR:
                lw_text_append(form.pass, &form.pass_len, LW_NEW_PASS_MAX, cp);
                break;
            case LW_K_BACKSPACE:
                lw_text_erase(form.pass, &form.pass_len);
                break;
            case LW_K_ENTER: {
                struct nm_users_user_edit proof = {0};
                uint8_t frame[NM_USERS_USER_EDIT_LEN];
                strncpy((char *)proof.actor, s->user, sizeof proof.actor - 1);
                memcpy(proof.actor_password, form.pass, form.pass_len);
                nm_users_user_edit_encode(&proof, frame, sizeof frame);
                memset_explicit(&proof, 0, sizeof proof);
                memset_explicit(form.pass, 0, sizeof form.pass);
                form.pass_len = 0;
                resume = nm_users_call(s->kbd->auth, NM_USERS_OP_PROOF, 0, 0, frame, sizeof frame,
                                       SCRATCH_VA, nullptr) == NM_USERS_OK;
                memset_explicit(frame, 0, sizeof frame);
                if (resume && auth_call(s->kbd->auth, NM_AUTH_OP_SESSION_LIVE, s->kbd->session_id,
                                        NM_VOID_CAP, nullptr) != 0)
                    s->logoff = s->ended = true;
                strcpy(form.msg, "Screen locked. Password refused.");
                break;
            }
            default:
                break;
            }
        }
    }
    lw_login_wipe(&form);
    back->base = shell_pixels;
    free(locked);
    forget_keys(s->kbd);
    if (!s->logoff)
        present(s->sc, 0, back->height);
}

/* Returns when the user leaves the shell ("exit"); true when the
 * account's session was ended instead. */
static bool run_shell(struct screen *sc, struct keyboard *kbd, const char *user) {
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
                              .read_text = read_text,
                              .bind_mount = bind_mount});
    present(sc, 0, sc->back.height);
    beat_at = 0;
    heartbeat(sc);
    login_scripts(&s);
    pad_text(&s.pad, PAD_STRONG, "welcome, %s. Try help, ld, path, env, tasks, load or nethack.", user);
    shell_prompt(&s);
    shell_present(&s);

    int last_min = c.min;
    struct key_event ev[2 * KEY_BATCH];
    for (;;) {
        size_t n = poll_keys(kbd, ev);
        heartbeat(sc);
        check_session(&s, 0);
        if (s.logoff) {
            free(work);
            return s.ended;
        }
        if (n == 0) {
            wait_events(kbd, IDLE_MS);
            heartbeat(sc);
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
                    return false;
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
                if (!strcmp(s.line, "lock")) {
                    lock_screen(&s);
                    i = n;
                } else {
                    nsh_line(&s.sh, s.line);
                }
                s.len = 0;
                s.line[0] = 0;
                if (s.sh.exit_requested || s.logoff) {
                    free(work);
                    return s.ended;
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

/* The change LOGON demanded: USER_PASSWORD with the old password as the
 * proof. NM_USERS_OK, the server's refusal, or -1. */
static int64_t change_password(struct nm_session *auth, const struct lw_login *l) {
    uint64_t cursor = 0, reply[2];
    struct nm_users_user_info info;
    for (unsigned guard = 0;; guard++) {
        uint8_t frame[NM_USERS_USER_INFO_LEN] = {0};
        int64_t st = nm_users_call(auth, NM_USERS_OP_USER_LIST, cursor, 0, frame, sizeof frame, SCRATCH_VA, reply);
        if (st != NM_USERS_OK)
            return st;
        if (!nm_users_user_info_decode(&info, frame, sizeof frame))
            return -1;
        if (strncmp((const char *)info.name, l->login, sizeof info.name) == 0)
            break;
        cursor = reply[0];
        if (cursor == 0 || guard == 4096)
            return NM_USERS_E_NO_USER;
    }
    struct nm_users_user_edit edit = {0};
    uint8_t frame[NM_USERS_USER_EDIT_LEN];
    int64_t st = NM_USERS_E_BAD_FIELD;
    if (l->login_len < sizeof edit.actor && l->pass_len < sizeof edit.actor_password &&
        l->fresh_len < sizeof edit.password) {
        memcpy(edit.actor, l->login, l->login_len);
        memcpy(edit.actor_password, l->pass, l->pass_len);
        memcpy(edit.password, l->fresh, l->fresh_len);
        nm_users_user_edit_encode(&edit, frame, sizeof frame);
        st = nm_users_call(auth, NM_USERS_OP_USER_PASSWORD, info.uid, 0, frame, sizeof frame, SCRATCH_VA, reply);
    }
    memset_explicit(&edit, 0, sizeof edit);
    memset_explicit(frame, 0, sizeof frame);
    return st;
}

/* The credentials are complete: LOGON (after the password change when
 * one was asked for), then the shell until the user leaves. `login`
 * ends in the state the screen shows next. True when a shell ran. */
static bool log_on(struct screen *sc, struct keyboard *kbd, struct lw_login *login, bool change) {
    struct nm_session *auth = kbd->auth;
    if (change) {
        int64_t st = change_password(auth, login);
        if (st == NM_USERS_E_WEAK_PASSWORD || st == NM_USERS_E_SAME_PASSWORD) {
            lw_login_ask_new(login, st == NM_USERS_E_WEAK_PASSWORD ? "the new password is too short"
                                                                   : "that is the old password, choose another");
            return false;
        }
        if (st != NM_USERS_OK) {
            nm_log("lwsyslogin: password change refused");
            lw_login_result(login, false);
            snprintf(login->msg, sizeof login->msg, "the password was not changed");
            return false;
        }
        nm_log("lwsyslogin: password changed");
        memset_explicit(login->pass, 0, sizeof login->pass);
        memcpy(login->pass, login->fresh, login->fresh_len);
        login->pass_len = login->fresh_len;
    }
    char user[LW_LOGIN_MAX + 1];
    memcpy(user, login->login, login->login_len + 1);
    uint64_t session = 0, fs_cap = NM_VOID_CAP;
    int64_t status = nm_auth_logon_fs(auth, login->login, login->pass, login->pass_len, SCRATCH_VA, &session, &fs_cap);
    if (status == NM_AUTH_E_MUST_CHANGE && !change) {
        nm_log("lwsyslogin: the password must be changed");
        lw_login_ask_new(login, "your password has expired: choose a new one");
        return false;
    }
    lw_login_wipe(login);
    nm_log(status == 0 ? "lwsyslogin: logon ok" : "lwsyslogin: logon refused");
    lw_login_result(login, status == 0);
    bool ran = false, ended = false;
    if (status == 0) {
        /* The shell runs as the user or not at all: on this console's
         * own file session it would see, and start, what the system may. */
        if (kbd->accounts)
            (void)nm_drain(kbd->accounts);
        kbd->session_id = session;
        if (fs_cap == NM_VOID_CAP || nomad_set_fs_session(fs_cap) != 0 ||
            auth_call(auth, NM_AUTH_OP_SESSION_LIVE, session, NM_VOID_CAP, nullptr) != 0) {
            nm_log("lwsyslogin: no file session for the user");
            snprintf(login->msg, sizeof login->msg, "the file system is not ready for this account, try again");
        } else {
            ended = run_shell(sc, kbd, user);
            ran = true;
        }
        (void)nomad_set_fs_session(0);
        (void)auth_call(auth, NM_AUTH_OP_LOGOFF, session, NM_VOID_CAP, nullptr);
    }
    if (fs_cap != NM_VOID_CAP)
        nomad_cap_destroy(fs_cap);
    if (ran) {
        forget_keys(kbd);
        lw_login_init(login);
        if (ended) {
            nm_log("lwsyslogin: the session was ended");
            snprintf(login->msg, sizeof login->msg, "your session was ended (usr logoff or an account change)");
        }
    }
    return ran;
}

int main(void) {
    static struct screen sc;
    open_screen(&sc);
    klog_open();

    struct lw_clock c;
    now(&c);
    static struct lw_login login;
    lw_login_init(&login);
    lw_draw_screen(&sc.back, &login, &c);
    login_log(&sc.back);
    present(&sc, 0, sc.back.height);
    heartbeat(&sc);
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
    watch_accounts(&kbd, &auth);
    nm_log("lwsyslogin: seat0 + auth up");
    (void)mkdir("/tmp/nethack", 0700);
    (void)mkdir("/tmp/nethack/save", 0700);

    lw_keys_init(&kbd.keys);
    int last_min = c.min;
    struct key_event ev[2 * KEY_BATCH];
    for (;;) {
        size_t n = poll_keys(&kbd, ev);
        bool redraw = false;
        heartbeat(&sc);
        if (klog_changed()) {
            login_log(&sc.back);
            present(&sc, 0, lw_prompt_panel_top(&sc.back));
        }
        if (n == 0) {
            wait_events(&kbd, IDLE_MS);
            heartbeat(&sc);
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
            if (act != LW_SUBMIT && act != LW_CHANGE)
                continue;
            /* Show "busy" before the call. */
            lw_draw_screen(&sc.back, &login, &c);
            login_log(&sc.back);
            present(&sc, 0, sc.back.height);
            if (log_on(&sc, &kbd, &login, act == LW_CHANGE))
                i = n;
            now(&c);
        }
        if (redraw) {
            lw_draw_screen(&sc.back, &login, &c);
            login_log(&sc.back);
            present(&sc, 0, sc.back.height);
            beat_at = 0;
            heartbeat(&sc);
        }
    }
}
