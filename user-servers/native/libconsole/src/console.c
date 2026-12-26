/* The console's sessions: see nomad/console.h. */
#include <nomad/console.h>

#include "padhost.h"
#include "panel.h"
#include "term.h"
#include "terminal.h"

#include <nomad.h>
#include <nomad/padwire.h>
#include <nomad/proto/pad.h>
#include <nomad/proto/term.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The sessions stack: the shell at the bottom, the newest child on top,
 * and the surface follows the top: a terminal on the whole of it, a pad
 * in the transcript. */
#define SESSIONS_MAX 8
/* Each pad session's ring (64 KiB) in its own window. */
#define SESSION_RING_VA UINT64_C(0x624000000000)
#define SESSION_RING_STEP UINT64_C(0x100000)

struct session {
    struct lw_padhost *pad;   /* a pad session, or */
    struct lw_terminal *term; /* a terminal (at most one) */
    uint64_t badge;
    unsigned slot; /* the ring window (pad) */
    char name[64];
    bool held; /* a failed terminal child: its last screen stays until a key */
};

struct con {
    struct con_config cf;
    struct lw_term term;
    struct pad pad;
    struct session st[SESSIONS_MAX];
    int depth;
    /* pad v3: background jobs' sessions (out of the stack, unseen), and
     * the stack index of the session whose child each one is. */
    struct session bg[SESSIONS_MAX];
    int bg_parent[SESSIONS_MAX];
    int bg_n;
    uint64_t badge; /* the last one given: each session gets its own */
    /* The input line the top session's question gets. */
    char line[NM_PAD_ANSWER_MAX + 1];
    size_t len;
    const char *asked; /* the question on the panel (identity, not text) */
    /* The terminal in front draws into its own pixels; the transcript's
     * stay as they were. */
    uint32_t *shell_pixels, *term_pixels, *work;
    bool term_shown;
    bool panel_dirty;
};

static struct session *top(struct con *c) {
    return &c->st[c->depth - 1];
}

static void present(struct con *c, int lo, int hi) {
    c->cf.host.present(c->cf.host.ctx, lo, hi);
}

static void clear_line(struct con *c) {
    memset_explicit(c->line, 0, sizeof c->line);
    c->len = 0;
}

/* The question on the panel is not the one asked any more. */
static void other_top(struct con *c) {
    c->asked = nullptr;
    clear_line(c);
    c->panel_dirty = true;
}

/* The panel for the top pad session: the shell's own prompt as it is
 * (the host started that shell itself). For another program: who holds
 * the console, or the program's question; its name stands before the
 * question, so a program cannot pass for the system asking. */
static void draw_panel(struct con *c) {
    struct session *t = top(c);
    struct gfx_surface *s = c->cf.surface;
    bool secret = false;
    const char *q = lw_padhost_asking(t->pad, &secret);
    const char *text = secret ? "" : c->line;
    size_t n = secret ? 0 : c->len;
    if (c->depth == 1) {
        lw_draw_prompt_panel(s, q ? q : "", q ? text : "", q ? n : 0);
    } else {
        char line[PAD_PROMPT_MAX + 48];
        if (q)
            snprintf(line, sizeof line, "[%.40s] %s", t->name, q);
        else
            snprintf(line, sizeof line, "running %.40s - Ctrl+C stops", t->name);
        lw_draw_prompt_panel(s, line, text, n);
    }
    present(c, lw_prompt_panel_top(s), s->height);
}

static bool open_pad(struct con *c, struct session *e, unsigned slot) {
    e->slot = slot;
    e->badge = ++c->badge;
    e->pad = lw_padhost_create(e->badge, SESSION_RING_VA + slot * SESSION_RING_STEP);
    if (!e->pad)
        return false;
    (void)lw_padhost_watch(e->pad, c->cf.waiter, c->cf.wake);
    return true;
}

static void close_session(struct con *c, struct session *e) {
    if (e->pad)
        lw_padhost_destroy(e->pad, &c->pad);
    if (e->term)
        lw_terminal_destroy(e->term);
    *e = (struct session){0};
}

/* Drops the background session `k`. */
static void drop_bg(struct con *c, int k) {
    close_session(c, &c->bg[k]);
    c->bg_n--;
    c->bg[k] = c->bg[c->bg_n];
    c->bg_parent[k] = c->bg_parent[c->bg_n];
    c->bg[c->bg_n] = (struct session){0};
}

/* Drops the sessions from index `i` up, and the background ones they own. */
static void pop_to(struct con *c, int i) {
    for (int k = c->bg_n - 1; k >= 0; k--)
        if (c->bg_parent[k] >= i)
            drop_bg(c, k);
    while (c->depth > i)
        close_session(c, &c->st[--c->depth]);
    other_top(c);
}

static unsigned free_slot(const struct con *c) {
    for (unsigned slot = 0; slot < SESSIONS_MAX; slot++) {
        bool used = false;
        for (int i = 0; i < c->depth; i++)
            used |= c->st[i].pad && c->st[i].slot == slot;
        for (int k = 0; k < c->bg_n; k++)
            used |= c->bg[k].pad && c->bg[k].slot == slot;
        if (!used)
            return slot;
    }
    return SESSIONS_MAX;
}

/* CHILD from session `i`: a new session on top. Only the top asks (the
 * shell waits for its child; a child's child stacks above it). */
static void child_request(struct con *c, int i) {
    uint64_t kind, reply;
    char name[64];
    if (!c->st[i].pad || !lw_padhost_child_request(c->st[i].pad, &kind, &reply, name))
        return;
    bool term_open = false;
    for (int j = 0; j < c->depth; j++)
        term_open |= c->st[j].term != nullptr;
    for (int k = 0; k < c->bg_n; k++)
        term_open |= c->bg[k].term != nullptr;
    unsigned slot = free_slot(c);
    if (i != c->depth - 1 || c->depth == SESSIONS_MAX || (kind == NM_PAD_CHILD_TERMINAL && term_open) ||
        (kind == NM_PAD_CHILD_PAD && slot == SESSIONS_MAX) || kind > NM_PAD_CHILD_TERMINAL) {
        lw_padhost_child_reply(reply, -1, 0);
        return;
    }
    struct session *e = &c->st[c->depth];
    *e = (struct session){0};
    memcpy(e->name, name, sizeof e->name);
    int64_t sender = -1;
    if (kind == NM_PAD_CHILD_TERMINAL) {
        e->badge = ++c->badge;
        e->term = lw_terminal_create(c->cf.surface, e->badge);
        if (e->term) {
            sender = lw_terminal_sender(e->term);
            (void)lw_terminal_watch(e->term, c->cf.waiter, c->cf.wake);
        }
    } else if (open_pad(c, e, slot)) {
        sender = lw_padhost_sender(e->pad);
    }
    if (sender < 0) {
        close_session(c, e);
        lw_padhost_child_reply(reply, -1, 0);
        return;
    }
    lw_padhost_child_reply(reply, sender, e->badge);
    c->depth++;
    other_top(c);
    nm_log("console: child started");
}

/* CHILD_END from session `i`: its child's session goes (and anything
 * stacked on it). A failed terminal child's last screen stays until a
 * key: its message is there. */
static void child_ended(struct con *c, int i) {
    uint64_t badge;
    int status;
    while (c->st[i].pad && lw_padhost_child_ended(c->st[i].pad, &badge, &status)) {
        bool was_bg = false;
        for (int k = 0; k < c->bg_n && !was_bg; k++)
            if (c->bg_parent[k] == i && (c->bg[k].badge & 0xFFFFFFFFu) == badge) {
                drop_bg(c, k);
                was_bg = true;
            }
        if (was_bg)
            continue;
        int j = i + 1;
        if (j >= c->depth || (c->st[j].badge & 0xFFFFFFFFu) != badge)
            continue;
        if (status) {
            char line[48];
            snprintf(line, sizeof line, "console: child status=%d", status);
            nm_log(line);
        }
        if (c->st[j].term && status && j == c->depth - 1) {
            c->st[j].held = true;
            continue;
        }
        pop_to(c, j);
    }
}

/* CHILD_SHOW from session `i` (pad v3): its child's session leaves the
 * front for the background list, or comes back on top. Only the
 * child right above `i` leaves; one comes back only while `i` is on
 * top. */
static void child_show(struct con *c, int i) {
    uint64_t badge;
    bool front;
    while (c->st[i].pad && lw_padhost_child_show(c->st[i].pad, &badge, &front)) {
        if (!front) {
            int j = i + 1;
            if (j != c->depth - 1 || (c->st[j].badge & 0xFFFFFFFFu) != badge || c->bg_n == SESSIONS_MAX)
                continue;
            c->bg[c->bg_n] = c->st[j];
            c->bg_parent[c->bg_n++] = i;
            c->st[j] = (struct session){0};
            c->depth--;
        } else {
            if (i != c->depth - 1 || c->depth == SESSIONS_MAX)
                continue;
            for (int k = 0; k < c->bg_n; k++) {
                if (c->bg_parent[k] != i || (c->bg[k].badge & 0xFFFFFFFFu) != badge)
                    continue;
                c->st[c->depth++] = c->bg[k];
                c->bg_n--;
                c->bg[k] = c->bg[c->bg_n];
                c->bg_parent[k] = c->bg_parent[c->bg_n];
                c->bg[c->bg_n] = (struct session){0};
                break;
            }
        }
        other_top(c);
    }
}

/* Switches the surface to the top session's kind. */
static void show_top(struct con *c) {
    struct session *t = top(c);
    bool want_term = t->term != nullptr;
    if (want_term == c->term_shown)
        return;
    c->term_shown = want_term;
    c->cf.surface->base = want_term ? c->term_pixels : c->shell_pixels;
    if (want_term)
        (void)lw_terminal_draw(t->term, c->cf.surface);
    else
        c->panel_dirty = true;
    c->cf.host.front(c->cf.host.ctx, t->name, want_term);
    present(c, 0, c->cf.surface->height);
}

/* --- The host's side ---------------------------------------------------- */

struct con *con_open(const struct con_config *config) {
    struct con *c = calloc(1, sizeof *c);
    if (!c)
        return nullptr;
    c->cf = *config;
    struct gfx_surface *s = config->surface;
    int bottom = lw_prompt_panel_top(s) - 8;
    if (bottom - config->top < GFX_CELL_H) {
        free(c);
        return nullptr;
    }
    /* The scratch of lw_term_init, and the terminal's own picture. */
    c->work = malloc((size_t)s->width * (size_t)(bottom - config->top) * sizeof *c->work);
    c->term_pixels = calloc(s->pitch * (size_t)s->height, sizeof *c->term_pixels);
    c->shell_pixels = s->base;
    gfx_fill(s, (struct gfx_rect){0, config->top, s->width, s->height - config->top}, C_BG);
    struct session *e = &c->st[0];
    snprintf(e->name, sizeof e->name, "%s", config->shell_name);
    if (!c->work || !c->term_pixels || !open_pad(c, e, 0)) {
        free(c->work);
        free(c->term_pixels);
        free(c);
        return nullptr;
    }
    c->depth = 1;
    lw_term_init(&c->term, s, c->work, config->top, bottom);
    c->term.pal = &lw_console_palette;
    pad_open_records(&c->pad, lw_term_records(&c->term));
    c->panel_dirty = true;
    return c;
}

int64_t con_shell_sender(struct con *c) {
    return lw_padhost_sender(c->st[0].pad);
}

void con_close(struct con *c) {
    if (!c)
        return;
    pop_to(c, 0);
    c->cf.surface->base = c->shell_pixels;
    free(c->term_pixels);
    free(c->work);
    free(c);
}

static void service(struct con *c, struct session *e) {
    if (e->pad)
        lw_padhost_service(e->pad, &c->pad);
    else if (e->term)
        lw_terminal_service(e->term);
}

static void show_records(struct con *c) {
    int lo, hi;
    if (!c->term_shown && lw_term_take_dirty(&c->term, &lo, &hi))
        present(c, lo, hi);
}

void con_service(struct con *c) {
    for (int i = 0; i < c->depth; i++)
        service(c, &c->st[i]);
    /* Background jobs live on: their records reach the transcript. */
    for (int k = 0; k < c->bg_n; k++)
        service(c, &c->bg[k]);
    for (int i = c->depth - 1; i >= 0; i--)
        child_ended(c, i);
    for (int i = c->depth - 1; i >= 0; i--)
        child_show(c, i);
    for (int i = 0; i < c->depth; i++)
        child_request(c, i);
    show_top(c);

    struct session *t = top(c);
    if (t->term) {
        if (lw_terminal_draw(t->term, c->cf.surface))
            present(c, 0, c->cf.surface->height);
        return;
    }
    show_records(c);
    bool secret;
    const char *q = lw_padhost_asking(t->pad, &secret);
    if (q != c->asked) {
        c->asked = q;
        c->panel_dirty = true;
    }
    if (c->panel_dirty) {
        c->panel_dirty = false;
        draw_panel(c);
    }
}

uint32_t con_next_ms(const struct con *c) {
    const struct session *t = &c->st[c->depth - 1];
    return t->term ? lw_terminal_next_ms(t->term) : UINT32_MAX;
}

void con_print(struct con *c, enum pad_style style, const char *line) {
    pad_text(&c->pad, style, "%s", line);
    show_records(c);
}

void con_redraw(struct con *c) {
    present(c, 0, c->cf.surface->height);
}

bool con_in_terminal(const struct con *c) {
    return c->st[c->depth - 1].term != nullptr;
}

void con_terminal_key(struct con *c, const struct nm_term_term_event *event) {
    struct session *t = top(c);
    if (!t->term || event->kind != NM_TERM_EVENT_KEY || (event->usage >> 16) != 7)
        return;
    if (t->held) {
        if (event->value == 1)
            pop_to(c, c->depth - 1);
        return;
    }
    uint64_t group = 0, out[2];
    int sig = lw_terminal_key(t->term, event, &group);
    if (sig)
        (void)nm_pm_call(c->cf.pm, NM_PM_OP_SIGNAL, group, (uint64_t)sig | NM_PM_SIGNAL_GROUP, out);
}

void con_key(struct con *c, enum con_key key, uint32_t cp) {
    struct session *t = top(c);
    if (t->term)
        return;
    if (key == CON_K_CLEAR) {
        lw_term_clear(&c->term);
        return;
    }
    /* Ctrl+C in front of a child: its parent stops it, and Ctrl+Z (pad
     * v3) stops the job the same way. At the shell's own prompt Ctrl+C
     * clears the line. */
    if ((key == CON_K_CANCEL || key == CON_K_SUSPEND) && c->depth > 1) {
        struct lw_padhost *parent = c->st[c->depth - 2].pad;
        if (parent)
            (key == CON_K_CANCEL ? lw_padhost_cancel : lw_padhost_suspend)(parent);
        return;
    }
    bool secret = false;
    if (!lw_padhost_asking(t->pad, &secret))
        return; /* nobody asks: keys typed now are dropped */
    switch (key) {
    case CON_K_CHAR:
        (void)lw_text_append(c->line, &c->len, NM_PAD_ANSWER_MAX, cp);
        break;
    case CON_K_BACKSPACE:
        lw_text_erase(c->line, &c->len);
        break;
    case CON_K_KILL_LINE:
    case CON_K_CANCEL:
        clear_line(c);
        break;
    case CON_K_ENTER:
    case CON_K_ESCAPE:
        lw_padhost_answer(t->pad, &c->pad, key == CON_K_ENTER ? c->line : nullptr, c->len);
        c->asked = nullptr;
        clear_line(c);
        break;
    default:
        return;
    }
    c->panel_dirty = true;
}

bool con_word_is(const struct con *c, const char *word) {
    bool secret = false;
    return c->depth == 1 && lw_padhost_asking(c->st[0].pad, &secret) && !secret && !strcmp(c->line, word);
}

void con_take_word(struct con *c) {
    con_print(c, PAD_DIM, c->line);
    clear_line(c);
    c->panel_dirty = true;
}
