/* lwsyslogin on the target: the boot framebuffer, seat0 through
 * srv-input, LOGON through srv-auth, then the shell (/system/binaries/nsh)
 * as a program, its records and its children's drawn on the screen. See login.h for the design. */
#include "keymap.h"
#include "login.h"
#include "padhost.h"
#include "term.h"
#include "terminal.h"

#include <nomad.h>
#include <nomad/gfx.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/padwire.h>
#include <nomad/proto/input.h>
#include <nomad/proto/pad.h>
#include <nomad/proto/term.h>
#include <nomad/proto/users.h>
#include <nomad/fsc.h>
#include <nomad/fsfile.h>
#include <nomad/proto/fs.h>
#include <nomad/proto/display.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* This program's own windows (below libc's 0x7D00_0000_0000). */
#define FB_VA UINT64_C(0x610000000000)
#define DSP_RING_VA UINT64_C(0x627000000000) /* srv-display: its session ring */
#define DSP_BUF_VA UINT64_C(0x628000000000)  /* srv-display: the pieces of the screen buffer */
#define DSP_CFG_VA UINT64_C(0x629000000000)  /* srv-display: one configuration frame */
#define SESSION_VA UINT64_C(0x620000000000) /* rings, 2 pages each */
#define PM_SESSION_VA (SESSION_VA + 0x30000) /* srv-exec: the shell's launch, wait, stop */
#define RING_VA UINT64_C(0x621000000000)
#define SAS_RING_VA (RING_VA + 0x10000)
#define SCRATCH_VA UINT64_C(0x622000000000)
#define LOG_VA UINT64_C(0x623000000000)
#define USER_FS_VA UINT64_C(0x626000000000) /* the user's file session (64 KiB windows) */

#define ROLE_OWNER NM_TAG('i', 'o', 'w', 'n')
#define ROLE_ADMIN NM_TAG('i', 'a', 'd', 'm')
#define AUTH_BRAND NM_TAG('a', 's', 'r', 'v')

static void die(const char *why) {
    nm_log(why);
    exit(1);
}

/* --- The screen --------------------------------------------------------- */

struct screen {
    struct gfx_surface fb;   /* the device (direct mode) */
    struct gfx_surface back; /* what we draw */
    /* Display-server mode: `back` is srv-display's own buffer and the
     * screen is shown by PRESENT. */
    bool served;
    struct nm_session dsp;
    uint64_t dsp_tag, dsp_buffer, dsp_config;
};

static int dsp_call(struct screen *sc, uint64_t op, uint64_t a, uint64_t b, uint64_t cap, uint64_t reply[4],
                    uint64_t *got) {
    uint64_t data[4] = {op, ++sc->dsp_tag, a, b};
    uint64_t caps[4] = {cap, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    const int modes[4] = {0, 0, 0, 0};
    return nm_session_call(&sc->dsp, data, caps, modes, reply, got);
}

/* The screen through srv-display, when its master door is ours (the
 * stand runs it): reads the output, takes a buffer of the output size,
 * maps its pieces, shows it once with an atomic commit. False means the
 * direct path of open_screen takes over: the recovery console must
 * never depend on this server. */
static bool open_served_screen(struct screen *sc) {
    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_DISPLAY_MASTER_BRAND, 0);
    uint64_t r[4], cap = NM_VOID_CAP;
    if (!door || nm_session_open(&sc->dsp, door->handle, DSP_RING_VA) != 0)
        return false;
    sc->dsp_tag = 0;
    if (dsp_call(sc, NM_DISPLAY_OP_GET_INFO, 0, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK)
        goto fail;
    int width = (int)(r[2] & 0xFFFF), height = (int)(r[2] >> 16 & 0xFFFF);
    uint8_t format = (uint8_t)(r[2] >> 32 & 0xFF);
    if (dsp_call(sc, NM_DISPLAY_OP_OUTPUT_INFO, 0, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK)
        goto fail;
    uint32_t output = (uint32_t)r[2];
    uint64_t topology = r[3];
    if (dsp_call(sc, NM_DISPLAY_OP_MODE_INFO, output, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK)
        goto fail;
    uint32_t mode = (uint32_t)r[2];
    uint64_t size = (uint64_t)width | (uint64_t)height << 32;
    if (dsp_call(sc, NM_DISPLAY_OP_BUF_CREATE, size, format, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK ||
        cap == NM_VOID_CAP)
        goto fail;
    uint32_t buffer = (uint32_t)r[2], pitch = (uint32_t)r[3];
    uint32_t pieces = (uint32_t)(r[3] >> 32 & 0xFFFF);
    uint64_t stride = (uint64_t)4096 << (r[3] >> 48 & 0xFF);
    if (nm_map(cap, 0, DSP_BUF_VA, NOMAD_MAP_CACHE_DEFAULT) < 0)
        goto fail;
    for (uint32_t i = 1; i < pieces; i++)
        if (dsp_call(sc, NM_DISPLAY_OP_BUF_PIECES, buffer, i, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK ||
            cap == NM_VOID_CAP || nm_map(cap, 0, DSP_BUF_VA + i * stride, NOMAD_MAP_CACHE_DEFAULT) < 0)
            goto fail;
    /* One configuration: the output, its mode, our buffer. */
    int64_t frame = nm_frame_alloc(0);
    if (frame < 0 || nm_map((uint64_t)frame, 1, DSP_CFG_VA, NOMAD_MAP_CACHE_DEFAULT) < 0)
        goto fail;
    struct nm_display_atomic_frame cfg = {.count = 1};
    cfg.entries[0] = (struct nm_display_atomic_entry){.output = output, .mode = mode, .buffer = buffer};
    memset((void *)(uintptr_t)DSP_CFG_VA, 0, 4096);
    if (nm_display_atomic_frame_encode(&cfg, (uint8_t *)(uintptr_t)DSP_CFG_VA, 4096) == 0)
        goto fail;
    if (dsp_call(sc, NM_DISPLAY_OP_GET_INFO, 0, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK)
        goto fail;
    uint64_t config = r[3] & 0xFFFFFFFFu;
    int64_t ref = nomad_cap_mint((uint64_t)frame, NOMAD_CAP_OWNED,
                                 NOMAD_RIGHT_READ | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    if (ref < 0 || dsp_call(sc, NM_DISPLAY_OP_ATOMIC_COMMIT, topology, config, (uint64_t)ref, r, &cap) != 0 ||
        r[1] != NM_DISPLAY_OK)
        goto fail;
    if (dsp_call(sc, NM_DISPLAY_OP_GET_INFO, 0, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK)
        goto fail;
    sc->dsp_buffer = buffer;
    sc->dsp_config = r[3] & 0xFFFFFFFFu;
    sc->back = (struct gfx_surface){(uint32_t *)(uintptr_t)DSP_BUF_VA, pitch, width, height, format};
    sc->served = true;
    nm_log("lwsyslogin: screen through srv-display");
    return true;
fail:
    nm_log("lwsyslogin: srv-display refused, direct framebuffer");
    return false;
}

static void open_screen(struct screen *sc) {
    if (open_served_screen(sc))
        return;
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
    if (sc->served) {
        if (lo < 0)
            lo = 0;
        if (hi > sc->back.height)
            hi = sc->back.height;
        if (hi <= lo)
            return;
        uint64_t r[4], cap = NM_VOID_CAP;
        uint64_t damage = (uint64_t)lo << 16 | (uint64_t)sc->back.width << 32 | (uint64_t)(hi - lo) << 48;
        (void)dsp_call(sc, NM_DISPLAY_OP_PRESENT, sc->dsp_buffer | sc->dsp_config << 32, damage, NM_VOID_CAP, r, &cap);
        return;
    }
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

/* srv-input sends the keys of Ctrl+Alt+Del on a private lane as well,
 * and there only the press that completes them. The two streams are
 * merged in device order; the private one drives nothing but the
 * secure attention, the ordinary one everything else. */
#define KEY_BATCH 32
struct keyboard {
    struct nm_seat owner, sas;
    struct lw_keys keys;
    struct { bool ctrl, alt, del; } attention;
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
    bool armed = kbd->attention.ctrl && kbd->attention.alt && kbd->attention.del;
    switch (ev->usage) {
    case 0x700e0: kbd->attention.ctrl = ev->value != 0; break;
    case 0x700e2: kbd->attention.alt = ev->value != 0; break;
    case 0x7004c: kbd->attention.del = ev->value != 0; break;
    default: break;
    }
    return !armed && kbd->attention.ctrl && kbd->attention.alt && kbd->attention.del;
}

/* Nothing is held down (a fresh start, or events were lost). */
static void release_keys(struct keyboard *kbd) {
    lw_keys_init(&kbd->keys);
    memset(&kbd->attention, 0, sizeof kbd->attention);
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
    release_keys(kbd);
}

/* The user's file session after LOGON: the shell's image is opened in
 * it, and the shell runs in it. */
static struct nm_fs user_fs;
static uint64_t user_fs_door = NM_VOID_CAP;

/* Each console session (a terminal or a pad) gets its own badge. */
static uint64_t session_badge;

/* --- The session after LOGON -------------------------------------------- */

/* The shell is a program (2026-12-15): /system/binaries/nsh, a pad
 * client of this console. It asks for each line on the input panel and
 * starts the other commands as its own children; each child gets a
 * console session of its own (pad v2 CHILD). The sessions stack: the
 * shell at the bottom, the newest child on top, and the screen follows
 * the top — a terminal on the whole screen, a pad in the transcript. */
#define NSH_PATH "/system/binaries/nsh"
/* What the shell's manifest asks for: the ceiling of what it starts.
 * The launch withholds what the account does not hold (PM NARROW). */
#define NSH_RIGHTS (UINT64_C(1) | 2 | 8 | 16 | 32) /* fs net auth media devices */
#define SESSIONS_MAX 8
/* Each pad session's ring (64 KiB) in its own window. */
#define SESSION_RING_VA UINT64_C(0x624000000000)
#define SESSION_RING_STEP UINT64_C(0x100000)

struct session {
    struct lw_padhost *pad; /* a pad session, or */
    struct lw_terminal *term; /* a terminal (at most one) */
    uint64_t badge;
    unsigned slot; /* the ring window (pad) */
    char name[64];
    bool held; /* a failed terminal child: its last screen stays until a key */
};

struct shell {
    struct screen *sc;
    struct lw_term term;
    struct pad pad;
    const char *user;
    struct keyboard *kbd;
    bool logoff;
    bool ended; /* logoff, because the account's session was ended */
    struct session st[SESSIONS_MAX];
    int depth;
    /* pad v3: background jobs' sessions (out of the stack, unseen), and
     * the stack index of the session whose child each one is. */
    struct session bg[SESSIONS_MAX];
    int bg_parent[SESSIONS_MAX];
    int bg_n;
    int64_t nsh_pid;
    struct nm_pm pm; /* srv-exec: the shell's launch, wait and stop */
    bool pm_up;
    /* The input line the top session's question gets. */
    char line[NM_PAD_ANSWER_MAX + 1];
    size_t len;
    const char *asked; /* the question on the panel (identity, not text) */
    /* The terminal in front draws into its own pixels; the transcript's
     * stay as they were. */
    uint32_t *shell_pixels, *term_pixels;
    bool term_shown;
    bool panel_dirty;
};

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

/* The session ends under a running program: the shell goes first (its
 * children go with the account's session: srv-exec stops every program
 * of a session srv-auth ended). */
static void stop_shell(struct shell *s) {
    uint64_t out[2];
    if (s->pm_up && s->nsh_pid > 0)
        (void)nm_pm_call(&s->pm, NM_PM_OP_KILL, (uint64_t)s->nsh_pid, 0, out);
}

static void check_session(struct shell *s) {
    if (s->logoff || !session_ended(s->kbd))
        return;
    s->logoff = s->ended = true;
    stop_shell(s);
}

/* The input panel while a program other than the shell is in front: who
 * holds the console, or the program's question. Its name stands before
 * the question, so a program cannot pass for the system asking. */
static void program_panel(struct shell *s, const char *name, const char *question, const char *text, size_t n) {
    char line[PAD_PROMPT_MAX + 48];
    if (question)
        snprintf(line, sizeof line, "[%.40s] %s", name, question);
    else
        snprintf(line, sizeof line, "running %.40s - Ctrl+C stops", name);
    lw_draw_prompt_panel(&s->sc->back, line, text, n);
    present(s->sc, lw_prompt_panel_top(&s->sc->back), s->sc->back.height);
}

static struct session *top(struct shell *s) {
    return &s->st[s->depth - 1];
}

/* The panel for the top pad session: the shell's own prompt as it is
 * (the console started that shell itself), anyone else's with its name. */
static void draw_panel(struct shell *s) {
    struct session *t = top(s);
    if (t->term)
        return;
    bool secret = false;
    const char *q = lw_padhost_asking(t->pad, &secret);
    const char *text = secret ? "" : s->line;
    size_t n = secret ? 0 : s->len;
    if (s->depth == 1)
        lw_draw_prompt_panel(&s->sc->back, q ? q : "", q ? text : "", q ? n : 0);
    else
        program_panel(s, t->name, q, text, n);
    present(s->sc, lw_prompt_panel_top(&s->sc->back), s->sc->back.height);
}

static bool open_pad(struct shell *s, struct session *e, unsigned slot) {
    e->slot = slot;
    e->badge = ++session_badge;
    e->pad = lw_padhost_create(e->badge, SESSION_RING_VA + slot * SESSION_RING_STEP);
    if (!e->pad)
        return false;
    (void)lw_padhost_watch(e->pad, &s->kbd->waiter, WAKE_SESSION);
    return true;
}

static void close_session(struct shell *s, struct session *e) {
    if (e->pad)
        lw_padhost_destroy(e->pad, &s->pad);
    if (e->term)
        lw_terminal_destroy(e->term);
    *e = (struct session){0};
}

/* Drops the background session `k`. */
static void drop_bg(struct shell *s, int k) {
    close_session(s, &s->bg[k]);
    s->bg_n--;
    s->bg[k] = s->bg[s->bg_n];
    s->bg_parent[k] = s->bg_parent[s->bg_n];
    s->bg[s->bg_n] = (struct session){0};
}

/* Drops the sessions from index `i` up, and the background ones they own. */
static void pop_to(struct shell *s, int i) {
    for (int k = s->bg_n - 1; k >= 0; k--)
        if (s->bg_parent[k] >= i)
            drop_bg(s, k);
    while (s->depth > i)
        close_session(s, &s->st[--s->depth]);
    s->asked = nullptr;
    s->len = 0;
    s->line[0] = 0;
    s->panel_dirty = true;
}

static unsigned free_slot(struct shell *s) {
    for (unsigned slot = 0; slot < SESSIONS_MAX; slot++) {
        bool used = false;
        for (int i = 0; i < s->depth; i++)
            used |= s->st[i].pad && s->st[i].slot == slot;
        for (int k = 0; k < s->bg_n; k++)
            used |= s->bg[k].pad && s->bg[k].slot == slot;
        if (!used)
            return slot;
    }
    return 0;
}

/* CHILD from session `i`: a new session on top. Only the top asks (the
 * shell waits for its child; a child's child stacks above it). */
static void child_request(struct shell *s, int i) {
    uint64_t kind, reply;
    char name[64];
    if (!s->st[i].pad || !lw_padhost_child_request(s->st[i].pad, &kind, &reply, name))
        return;
    bool term_open = false;
    for (int j = 0; j < s->depth; j++)
        term_open |= s->st[j].term != nullptr;
    for (int k = 0; k < s->bg_n; k++)
        term_open |= s->bg[k].term != nullptr;
    if (i != s->depth - 1 || s->depth == SESSIONS_MAX || (kind == NM_PAD_CHILD_TERMINAL && term_open) ||
        kind > NM_PAD_CHILD_TERMINAL) {
        lw_padhost_child_reply(reply, -1, 0);
        return;
    }
    struct session *e = &s->st[s->depth];
    *e = (struct session){0};
    memcpy(e->name, name, sizeof e->name);
    int64_t sender = -1;
    if (kind == NM_PAD_CHILD_TERMINAL) {
        e->badge = ++session_badge;
        e->term = lw_terminal_create(&s->sc->back, e->badge);
        if (e->term) {
            sender = lw_terminal_sender(e->term);
            (void)lw_terminal_watch(e->term, &s->kbd->waiter, WAKE_SESSION);
        }
    } else if (open_pad(s, e, free_slot(s))) {
        sender = lw_padhost_sender(e->pad);
    }
    if (sender < 0) {
        close_session(s, e);
        lw_padhost_child_reply(reply, -1, 0);
        return;
    }
    lw_padhost_child_reply(reply, sender, e->badge);
    s->depth++;
    s->asked = nullptr;
    s->len = 0;
    s->line[0] = 0;
    s->panel_dirty = true;
    nm_log("lwsyslogin: child started");
}

/* CHILD_END from session `i`: its child's session goes (and anything
 * stacked on it). A failed terminal child's last screen stays until a
 * key: its message is there. */
static void child_ended(struct shell *s, int i) {
    uint64_t badge;
    int status;
    while (s->st[i].pad && lw_padhost_child_ended(s->st[i].pad, &badge, &status)) {
        bool was_bg = false;
        for (int k = 0; k < s->bg_n && !was_bg; k++)
            if (s->bg_parent[k] == i && (s->bg[k].badge & 0xFFFFFFFFu) == badge) {
                drop_bg(s, k);
                was_bg = true;
            }
        if (was_bg)
            continue;
        int j = i + 1;
        if (j >= s->depth || (s->st[j].badge & 0xFFFFFFFFu) != badge)
            continue;
        if (status) {
            char line[48];
            snprintf(line, sizeof line, "lwsyslogin: child status=%d", status);
            nm_log(line);
        }
        if (s->st[j].term && status && j == s->depth - 1) {
            s->st[j].held = true;
            continue;
        }
        pop_to(s, j);
    }
}

/* CHILD_SHOW from session `i` (pad v3): its child's session leaves the
 * front for the background list, or comes back on top. Only the
 * child right above `i` leaves; one comes back only while `i` is on
 * top. */
static void child_show(struct shell *s, int i) {
    uint64_t badge;
    bool front;
    while (s->st[i].pad && lw_padhost_child_show(s->st[i].pad, &badge, &front)) {
        if (!front) {
            int j = i + 1;
            if (j != s->depth - 1 || (s->st[j].badge & 0xFFFFFFFFu) != badge || s->bg_n == SESSIONS_MAX)
                continue;
            s->bg[s->bg_n] = s->st[j];
            s->bg_parent[s->bg_n++] = i;
            s->st[j] = (struct session){0};
            s->depth--;
        } else {
            if (i != s->depth - 1 || s->depth == SESSIONS_MAX)
                continue;
            for (int k = 0; k < s->bg_n; k++) {
                if (s->bg_parent[k] != i || (s->bg[k].badge & 0xFFFFFFFFu) != badge)
                    continue;
                s->st[s->depth++] = s->bg[k];
                s->bg_n--;
                s->bg[k] = s->bg[s->bg_n];
                s->bg_parent[k] = s->bg_parent[s->bg_n];
                s->bg[s->bg_n] = (struct session){0};
                break;
            }
        }
        s->asked = nullptr;
        s->len = 0;
        s->line[0] = 0;
        s->panel_dirty = true;
    }
}

/* Switches the screen to the top session's kind. */
static void show_top(struct shell *s) {
    struct session *t = top(s);
    bool want_term = t->term != nullptr;
    if (want_term && !s->term_shown) {
        s->sc->back.base = s->term_pixels;
        s->term_shown = true;
        if (lw_terminal_draw(t->term, &s->sc->back))
            present(s->sc, 0, s->sc->back.height);
        else
            present(s->sc, 0, s->sc->back.height);
    } else if (!want_term && s->term_shown) {
        s->sc->back.base = s->shell_pixels;
        s->term_shown = false;
        forget_keys(s->kbd);
        present(s->sc, 0, s->sc->back.height);
        s->panel_dirty = true;
    }
}

static bool blob_put(char *blob, size_t *at, size_t cap, const char *word) {
    size_t n = strlen(word) + 1;
    if (*at + n > cap)
        return false;
    memcpy(blob + *at, word, n);
    *at += n;
    return true;
}

/* The birth blob srv-exec bakes: argv, envp, an empty fd section. */
static size_t birth_blob(char *blob, size_t cap, char *const argv[], const char *const envp[]) {
    size_t at = 0;
    for (int i = 0; argv[i]; i++)
        if (!blob_put(blob, &at, cap, argv[i]))
            return 0;
    if (!blob_put(blob, &at, cap, ""))
        return 0;
    for (int i = 0; envp[i]; i++)
        if (!blob_put(blob, &at, cap, envp[i]))
            return 0;
    if (!blob_put(blob, &at, cap, "") || !blob_put(blob, &at, cap, ""))
        return 0;
    return at;
}

static bool user_dir(const char *path) {
    uint64_t h;
    if (nm_fs_open(&user_fs, nullptr, path, strlen(path), &h) != NM_FS_OK)
        return false;
    unsigned kind = 0;
    bool dir = nm_fs_kind(&user_fs, h, &kind) == NM_FS_OK && kind == NM_FS_KIND_DIR;
    nm_fs_close(&user_fs, h);
    return dir;
}

/* srv-exec's LAUNCH_PAD for the shell: the image (and the manifest
 * beside it in a boot pack) opened in the user's file session, that
 * session and a purse of this console's pool conveyed, the pad sender.
 * The pid, or a negative PM status. */
static int64_t launch_shell(struct shell *s, const char *blob, size_t len, int64_t sender) {
    uint64_t image, sidecar, out[2];
    if (nm_fs_open(&user_fs, nullptr, NSH_PATH, strlen(NSH_PATH), &image) != NM_FS_OK)
        return -3; /* PM_E_BAD_HANDLE */
    if (nm_fs_open(&user_fs, nullptr, NSH_PATH ".mf", strlen(NSH_PATH ".mf"), &sidecar) != NM_FS_OK)
        sidecar = image;
    int64_t result = -7; /* PM_E_RESOURCES */
    const struct nm_entry *pool = nm_tranche_find(NM_ROLE_POOL, 0, 0);
    int64_t fs = nomad_cap_mint(user_fs_door, NOMAD_CAP_REF, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    int64_t purse = pool ? nomad_cap_mint(pool->handle, NOMAD_CAP_REF,
                                          NOMAD_RIGHT_ALLOC | NOMAD_RIGHT_MINT | NOMAD_RIGHT_TRANSFER, 0)
                         : -1;
    if (fs < 0 || purse < 0)
        goto done;
    for (size_t at = 0; at < len; at += 16) {
        uint64_t w[2] = {0, 0};
        memcpy(w, blob + at, len - at < 16 ? len - at : 16);
        int64_t st = nm_pm_call(&s->pm, NM_PM_OP_ARGV, w[0], w[1], out);
        if (st != 0) {
            result = st > 0 ? -st : -7;
            goto done;
        }
    }
    const uint64_t caps[4] = {(uint64_t)fs, (uint64_t)purse, (uint64_t)sender, NM_VOID_CAP};
    uint64_t proc = NM_VOID_CAP;
    int64_t st = nm_pm_call_caps(&s->pm, NM_PM_OP_LAUNCH_PAD, image, sidecar, caps, out, &proc);
    fs = purse = -1; /* conveyed: spent whatever the answer */
    if (proc != NM_VOID_CAP)
        (void)nomad_cap_destroy(proc);
    result = st == 0 ? (int64_t)out[0] : st > 0 ? -st : -7;
done:
    if (fs >= 0)
        (void)nomad_cap_destroy((uint64_t)fs);
    if (purse >= 0)
        (void)nomad_cap_destroy((uint64_t)purse);
    if (sidecar != image)
        nm_fs_close(&user_fs, sidecar);
    nm_fs_close(&user_fs, image);
    return result;
}

/* Starts the shell in session 0: as the user (in the user's file
 * session), with what the account does not hold withheld. */
static int64_t start_shell(struct shell *s) {
    struct session *e = &s->st[0];
    *e = (struct session){0};
    strcpy(e->name, "nsh");
    if (!s->pm_up || !open_pad(s, e, 0))
        return -7;
    s->depth = 1;
    int64_t sender = lw_padhost_sender(e->pad);
    if (sender < 0)
        return -7;
    uint64_t rights = 0;
    if (auth_call(s->kbd->auth, NM_AUTH_OP_SESSION_LIVE, s->kbd->session_id, NM_VOID_CAP, &rights) != 0)
        rights = 0;
    uint64_t withheld = NSH_RIGHTS & ~rights, out[2];
    if (withheld && nm_pm_call(&s->pm, NM_PM_OP_NARROW, withheld, 0, out) != 0) {
        (void)nomad_cap_destroy((uint64_t)sender);
        return -2; /* PM_E_NO_AUTHORITY: never wider than the account */
    }
    char user[LW_LOGIN_MAX + 8], home[LW_LOGIN_MAX + 16], dir[LW_LOGIN_MAX + 8];
    snprintf(user, sizeof user, "USER=%s", s->user);
    snprintf(dir, sizeof dir, "/home/%s", s->user);
    snprintf(home, sizeof home, "HOME=%s", user_dir(dir) ? dir : "/tmp");
    const char *env[] = {user, home, "PWD=/", nullptr};
    char *argv[] = {"nsh", "-l", nullptr};
    static char blob[1024];
    size_t len = birth_blob(blob, sizeof blob, argv, env);
    if (len == 0) {
        (void)nomad_cap_destroy((uint64_t)sender);
        return -11; /* PM_E_ARGS */
    }
    return launch_shell(s, blob, len, sender);
}

/* Whether the shell is gone. The first look parks a wake on the
 * console's own handle: srv-exec rings it at the death. */
static bool shell_gone(struct shell *s, bool *parked) {
    uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP}, out[2];
    uint64_t flags = NM_PM_WAIT_NOHANG;
    if (!*parked) {
        int64_t ref = nomad_cap_mint(s->kbd->waiter.sync, NOMAD_CAP_OWNED,
                                     NOMAD_RIGHT_SIGNAL | NOMAD_RIGHT_TRANSFER, 0);
        if (ref >= 0) {
            caps[0] = (uint64_t)ref;
            flags = NM_PM_WAIT_PARK;
            *parked = true;
        }
    }
    if (nm_pm_call_caps(&s->pm, NM_PM_OP_WAIT, (uint64_t)s->nsh_pid, flags, caps, out, nullptr) != 0)
        return true; /* no such program: it is gone */
    return out[0] != 0;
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
        check_session(s);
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

/* Keys for the top session. */
static void session_keys(struct shell *s, struct key_event *ev, size_t n) {
    for (size_t i = 0; i < n && !s->logoff; ++i) {
        if (ev[i].raw.flags & 2u)
            release_keys(s->kbd);
        if (ev[i].reserved) {
            s->logoff = secure_attention(s->kbd, &ev[i].raw);
            continue;
        }
        struct session *t = top(s);
        if (t->term) {
            const struct nm_input_event *raw = &ev[i].raw;
            uint32_t cp = lw_keys_layout(&s->kbd->keys, raw->usage, raw->value);
            if (t->held) {
                if ((raw->usage >> 16) == 7 && raw->value == 1)
                    pop_to(s, s->depth - 1);
                continue;
            }
            if ((raw->usage >> 16) == 7) {
                const struct nm_term_term_event key = {
                    .time_ns = raw->time_ns, .kind = NM_TERM_EVENT_KEY,
                    .mods = lw_keys_modifiers(&s->kbd->keys), .usage = raw->usage,
                    .codepoint = cp, .value = raw->value,
                };
                uint64_t group = 0;
                int sig = lw_terminal_key(t->term, &key, &group);
                if (sig && s->pm_up) {
                    uint64_t out[2];
                    (void)nm_pm_call(&s->pm, NM_PM_OP_SIGNAL, group, (uint64_t)sig | NM_PM_SIGNAL_GROUP, out);
                }
            }
            continue;
        }
        bool secret = false;
        const char *q = lw_padhost_asking(t->pad, &secret);
        uint32_t cp;
        enum lw_keycode key = lw_keys_feed(&s->kbd->keys, ev[i].raw.usage, ev[i].raw.value, &cp);
        if (key == LW_K_CLEAR) {
            lw_term_clear(&s->term);
            continue;
        }
        /* Ctrl+C in front of a child: its parent stops it. At the
         * shell's own prompt it clears the line. */
        if (key == LW_K_CANCEL && s->depth > 1) {
            if (s->st[s->depth - 2].pad)
                lw_padhost_cancel(s->st[s->depth - 2].pad);
            continue;
        }
        /* Ctrl+Z the same way (pad v3): its parent stops the job. */
        if (key == LW_K_SUSPEND && s->depth > 1) {
            if (s->st[s->depth - 2].pad)
                lw_padhost_suspend(s->st[s->depth - 2].pad);
            continue;
        }
        if (!q)
            continue; /* nobody asks: keys typed now are dropped */
        switch (key) {
        case LW_K_CHAR:
            (void)lw_text_append(s->line, &s->len, NM_PAD_ANSWER_MAX, cp);
            break;
        case LW_K_BACKSPACE:
            lw_text_erase(s->line, &s->len);
            break;
        case LW_K_KILL_LINE:
        case LW_K_CANCEL:
            memset_explicit(s->line, 0, sizeof s->line);
            s->len = 0;
            break;
        case LW_K_ENTER:
        case LW_K_ESCAPE:
            if (key == LW_K_ENTER && s->depth == 1 && !strcmp(s->line, "lock")) {
                /* The console's own word: the shell never sees it. */
                lw_term_text(&s->term, PAD_DIM, "lock");
                shell_present(s);
                lock_screen(s);
            } else {
                lw_padhost_answer(t->pad, &s->pad, key == LW_K_ENTER ? s->line : nullptr, s->len);
                s->asked = nullptr;
            }
            memset_explicit(s->line, 0, sizeof s->line);
            s->len = 0;
            break;
        default:
            continue;
        }
        s->panel_dirty = true;
    }
}

/* Returns when the shell ends ("exit") or the user leaves; true when the
 * account's session was ended instead. */
static bool run_shell(struct screen *sc, struct keyboard *kbd, const char *user) {
    static struct shell s;
    s = (struct shell){.sc = sc, .user = user, .kbd = kbd, .nsh_pid = -1};
    s.pm_up = nm_pm_open(&s.pm, PM_SESSION_VA) == 0;
    gfx_fill(&sc->back, (struct gfx_rect){0, 0, sc->back.width, sc->back.height}, 0x000000);
    struct lw_clock c;
    now(&c);
    int header = lw_draw_header(&sc->back, &c) + 8;
    size_t pixels = (size_t)sc->back.width * (size_t)sc->back.height;
    uint32_t *work = malloc((size_t)sc->back.width * (size_t)(sc->back.height - header) * sizeof(uint32_t));
    s.term_pixels = malloc(pixels * sizeof(uint32_t));
    if (!work || !s.term_pixels)
        die("lwsyslogin: no memory");
    s.shell_pixels = sc->back.base;
    lw_term_init(&s.term, &sc->back, work, header, lw_prompt_panel_top(&sc->back) - 8);
    s.term.pal = &lw_console_palette;
    pad_open_records(&s.pad, lw_term_records(&s.term));
    present(sc, 0, sc->back.height);
    beat_at = 0;
    heartbeat(sc);

    s.nsh_pid = start_shell(&s);
    if (s.nsh_pid < 0) {
        char why[48];
        snprintf(why, sizeof why, "lwsyslogin: no shell (%d)", (int)-s.nsh_pid);
        nm_log(why);
        pad_text(&s.pad, PAD_ERROR, "the shell (" NSH_PATH ") did not start: error %d", (int)-s.nsh_pid);
        shell_present(&s);
    }
    s.panel_dirty = true;

    int last_min = c.min;
    bool parked = false;
    struct key_event ev[2 * KEY_BATCH];
    while (!s.logoff) {
        /* The sessions' words: records, questions, children. */
        for (int i = 0; i < s.depth; i++) {
            if (s.st[i].pad)
                lw_padhost_service(s.st[i].pad, &s.pad);
            else if (s.st[i].term)
                lw_terminal_service(s.st[i].term);
        }
        /* Background jobs live on: their records reach the transcript. */
        for (int k = 0; k < s.bg_n; k++) {
            if (s.bg[k].pad)
                lw_padhost_service(s.bg[k].pad, &s.pad);
            else if (s.bg[k].term)
                lw_terminal_service(s.bg[k].term);
        }
        for (int i = s.depth - 1; i >= 0; i--)
            child_ended(&s, i);
        for (int i = s.depth - 1; i >= 0; i--)
            child_show(&s, i);
        for (int i = 0; i < s.depth; i++)
            child_request(&s, i);
        show_top(&s);

        struct session *t = top(&s);
        if (t->term) {
            if (lw_terminal_draw(t->term, &sc->back))
                present(sc, 0, sc->back.height);
        } else {
            shell_present(&s);
            bool secret;
            const char *q = lw_padhost_asking(t->pad, &secret);
            if (q != s.asked) {
                s.asked = q;
                s.panel_dirty = true;
            }
            if (s.panel_dirty) {
                draw_panel(&s);
                s.panel_dirty = false;
            }
        }

        size_t n = poll_keys(kbd, ev);
        session_keys(&s, ev, n);
        check_session(&s);
        if (s.nsh_pid < 0 || shell_gone(&s, &parked))
            break; /* the shell ended: the session ends with it */
        if (n == 0) {
            wait_events(kbd, t->term ? lw_terminal_next_ms(t->term) : IDLE_MS);
            if (!top(&s)->term) {
                heartbeat(sc);
                now(&c);
                if (c.min != last_min) {
                    last_min = c.min;
                    shell_header(&s);
                }
            }
        }
    }
    if (s.logoff)
        stop_shell(&s);
    if (s.nsh_pid < 0 && !s.logoff) {
        /* No shell: the message stays until a key. */
        for (bool held = true; held && !s.logoff;) {
            size_t n = poll_keys(kbd, ev);
            for (size_t i = 0; i < n; ++i)
                held = !(ev[i].reserved || ((ev[i].raw.usage >> 16) == 7 && ev[i].raw.value == 1));
            if (n == 0)
                wait_events(kbd, IDLE_MS);
        }
    }
    pop_to(&s, 0);
    if (s.pm_up)
        nm_pm_close(&s.pm);
    sc->back.base = s.shell_pixels;
    free(s.term_pixels);
    free(work);
    forget_keys(kbd);
    return s.ended;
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
        user_fs_door = fs_cap;
        bool fs_up = fs_cap != NM_VOID_CAP && nm_fs_connect_door(&user_fs, fs_cap, USER_FS_VA) == 0;
        if (!fs_up ||
            auth_call(auth, NM_AUTH_OP_SESSION_LIVE, session, NM_VOID_CAP, nullptr) != 0) {
            nm_log("lwsyslogin: no file session for the user");
            snprintf(login->msg, sizeof login->msg, "the file system is not ready for this account, try again");
        } else {
            ended = run_shell(sc, kbd, user);
            ran = true;
        }
        if (fs_up)
            nm_fs_disconnect(&user_fs);
        user_fs = (struct nm_fs){0};
        user_fs_door = NM_VOID_CAP;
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
    /* One handle for everything: keys, sessions, the shell's death. */
    if (nm_waiter_init(&kbd.waiter) != 0)
        die("lwsyslogin: no sleep handle");
    if (nm_seat_wake(&kbd.owner, &kbd.waiter, WAKE_KEYS) != 0 || nm_seat_wake(&kbd.sas, &kbd.waiter, WAKE_SAS) != 0)
        nm_log("lwsyslogin: no input wake lane, keys wait for the idle tick");
    const struct nm_entry *auth_e = nm_tranche_find(NM_ROLE_SERVICE, AUTH_BRAND, 0);
    static struct nm_session auth;
    if (!auth_e || nm_session_open(&auth, auth_e->handle, SESSION_VA + 0x10000) != 0)
        die("lwsyslogin: no auth session");
    watch_accounts(&kbd, &auth);
    nm_log("lwsyslogin: seat0 + auth up");
    /* NetHack's playground (the port's own place, made by the system). */
    static struct nm_fs fs;
    if (nm_fs_connect(&fs, USER_FS_VA) == 0) {
        (void)nm_fs_mkdir(&fs, "/tmp", "nethack", 0700);
        (void)nm_fs_mkdir(&fs, "/tmp/nethack", "save", 0700);
        nm_fs_disconnect(&fs);
    }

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
            if (ev[i].raw.flags & 2u)
                release_keys(&kbd);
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
