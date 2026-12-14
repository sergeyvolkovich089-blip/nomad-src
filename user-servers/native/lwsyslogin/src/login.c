/* lwsyslogin core: the login state machine and its two renderers. */
#include "login.h"

#include <nomad/gfx.h>
#include <nomad/pad.h>

#include <stdio.h>
#include <string.h>

/* A wipe the compiler may not elide. C23's memset_explicit is the
 * right word, but not every host libc declares it yet (the target SDK
 * does); where it is missing a volatile byte loop is the honest stand-in. */
static void wipe_bytes(void *p, size_t n) {
    volatile unsigned char *q = p;
    while (n--)
        *q++ = 0;
}

static const char TITLE[] = "NOMAD Low Level user IO";

/* Screen colors. */
enum : uint32_t {
    C_BG = 0x000000,
    C_PANEL = 0xFFFFFF,   /* the header and login panels' fill */
    C_SHADOW = 0x3C8C5A,  /* their greenish drop shadow */
    C_TEXT = 0x101010,    /* text on a panel */
    C_INPUT = 0x000000,   /* typed text and the cursor */
    C_FIELD = 0x909090,   /* an input field's underline */
    C_ERROR = 0xFF5050,   /* the message, on the black field */
};

void lw_format_stamp(char *buf, size_t n, const struct lw_clock *c) {
    snprintf(buf, n, "%d.%d.%d %d.%02d", c->day, c->mon, c->year, c->hour, c->min);
}

void lw_login_init(struct lw_login *l) {
    memset(l, 0, sizeof *l);
}

static void wipe_fresh(struct lw_login *l) {
    wipe_bytes(l->fresh, sizeof l->fresh);
    wipe_bytes(l->again, sizeof l->again);
    l->fresh_len = l->again_len = 0;
    l->change = false;
}

static void wipe_pass(struct lw_login *l) {
    wipe_fresh(l);
    wipe_bytes(l->pass, sizeof l->pass);
    l->pass_len = 0;
}

static size_t utf8_encode(uint32_t cp, char out[4]) {
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

static bool is_control(uint32_t cp) {
    return cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp < 0xA0) || (cp >= 0xD800 && cp < 0xE000) ||
           cp > 0x10FFFF;
}

/* Appends cp to buf (capacity cap bytes, NUL kept). */
bool lw_text_append(char *buf, size_t *len, size_t cap, uint32_t cp) {
    if (is_control(cp))
        return false;
    char enc[4];
    size_t k = utf8_encode(cp, enc);
    if (*len + k > cap)
        return false;
    memcpy(buf + *len, enc, k);
    *len += k;
    buf[*len] = 0;
    return true;
}

/* Drops the last code point. */
void lw_text_erase(char *buf, size_t *len) {
    if (!*len)
        return;
    size_t i = *len - 1;
    while (i > 0 && ((unsigned char)buf[i] & 0xC0) == 0x80)
        i--;
    memset(buf + i, 0, *len - i);
    *len = i;
}

void lw_login_ask_new(struct lw_login *l, const char *why) {
    wipe_fresh(l);
    l->change = true;
    l->field = LW_FIELD_NEW;
    l->last = LW_EV_TO_NEW;
    snprintf(l->msg, sizeof l->msg, "%s", why);
}

/* A key on the new password or its repeat. */
static enum lw_action change_key(struct lw_login *l, enum lw_key key, uint32_t cp) {
    bool repeat = l->field == LW_FIELD_REPEAT;
    char *buf = repeat ? l->again : l->fresh;
    size_t *len = repeat ? &l->again_len : &l->fresh_len;
    switch (key) {
    case LW_KEY_CHAR:
        lw_text_append(buf, len, LW_NEW_PASS_MAX, cp);
        return LW_NONE; /* no echo */
    case LW_KEY_BACKSPACE:
        if (repeat && !*len) {
            lw_login_ask_new(l, "");
            return LW_REDRAW;
        }
        lw_text_erase(buf, len);
        return LW_NONE;
    case LW_KEY_ENTER:
        if (!*len)
            return LW_NONE;
        if (!repeat) {
            l->field = LW_FIELD_REPEAT;
            l->msg[0] = 0;
            l->last = LW_EV_TO_REPEAT;
            return LW_REDRAW;
        }
        if (strcmp(l->fresh, l->again) != 0) {
            lw_login_ask_new(l, "the passwords differ, type the new one again");
            return LW_REDRAW;
        }
        l->field = LW_FIELD_BUSY;
        l->last = LW_EV_SUBMIT;
        return LW_CHANGE;
    case LW_KEY_ESCAPE:
        break;
    }
    return LW_NONE;
}

enum lw_action lw_login_key(struct lw_login *l, enum lw_key key, uint32_t cp) {
    l->last = LW_EV_NONE;
    switch (l->field) {
    case LW_FIELD_BUSY:
        return LW_NONE;
    case LW_FIELD_NEW:
    case LW_FIELD_REPEAT:
        if (key != LW_KEY_ESCAPE)
            return change_key(l, key, cp);
        break;
    case LW_FIELD_LOGIN:
        switch (key) {
        case LW_KEY_CHAR:
            if (is_control(cp) || cp == ' ' || !lw_text_append(l->login, &l->login_len, LW_LOGIN_MAX, cp))
                return LW_NONE;
            l->msg[0] = 0;
            l->last = LW_EV_ECHO;
            return LW_ECHO;
        case LW_KEY_BACKSPACE:
            if (!l->login_len)
                return LW_NONE;
            lw_text_erase(l->login, &l->login_len);
            l->last = LW_EV_ERASE;
            return LW_REDRAW;
        case LW_KEY_ENTER:
            if (!l->login_len)
                return LW_NONE;
            l->field = LW_FIELD_PASSWORD;
            l->msg[0] = 0;
            l->last = LW_EV_TO_PASSWORD;
            return LW_REDRAW;
        case LW_KEY_ESCAPE:
            break;
        }
        break;
    case LW_FIELD_PASSWORD:
        switch (key) {
        case LW_KEY_CHAR:
            if (!is_control(cp))
                lw_text_append(l->pass, &l->pass_len, LW_PASS_MAX, cp);
            return LW_NONE; /* no echo: nothing on screen changes */
        case LW_KEY_BACKSPACE:
            if (l->pass_len) {
                lw_text_erase(l->pass, &l->pass_len);
                return LW_NONE;
            }
            l->field = LW_FIELD_LOGIN;
            l->last = LW_EV_TO_LOGIN;
            return LW_REDRAW;
        case LW_KEY_ENTER:
            l->field = LW_FIELD_BUSY;
            l->last = LW_EV_SUBMIT;
            return LW_SUBMIT;
        case LW_KEY_ESCAPE:
            break;
        }
        break;
    }
    /* Escape: start over. */
    wipe_pass(l);
    memset(l->login, 0, sizeof l->login);
    l->login_len = 0;
    l->field = LW_FIELD_LOGIN;
    l->msg[0] = 0;
    l->last = LW_EV_RESET;
    return LW_REDRAW;
}

void lw_login_wipe(struct lw_login *l) {
    wipe_pass(l);
}

void lw_login_result(struct lw_login *l, bool ok) {
    unsigned failures = ok ? 0 : l->failures + 1;
    lw_login_init(l);
    l->failures = failures;
    if (!ok)
        snprintf(l->msg, sizeof l->msg, "login incorrect");
}

/* --- The framebuffer screen ----------------------------------------- */

enum {
    MARGIN = 8,
    SHADOW = 4,     /* shadow offset, right and down */
    PANEL_PAD = 6,  /* text inset inside a panel */
    FIELD_CELLS = 24,
    UNDERLINE = 2,
};

/* A white panel with its shadow; returns the text's y. */
static int panel(struct gfx_surface *s, struct gfx_rect r) {
    gfx_fill(s, (struct gfx_rect){r.x + SHADOW, r.y + SHADOW, r.w, r.h}, C_SHADOW);
    gfx_fill(s, r, C_PANEL);
    return r.y + PANEL_PAD;
}

/* An input field at (x, y): its text (clipped to the field) over a gray
 * underline. Returns the x just past the text, for the cursor. */
static int field(struct gfx_surface *s, int x, int y, int w, const char *text, size_t n) {
    gfx_hline(s, x, y + GFX_CELL_H + 1, w, UNDERLINE, C_FIELD);
    return x + gfx_text(s, x, y, text, n, C_INPUT, GFX_TRANSPARENT, x + w - GFX_CELL_W);
}

int lw_draw_header(struct gfx_surface *s, const struct lw_clock *c) {
    const int panel_w = s->width - 2 * MARGIN - SHADOW;
    const int panel_h = GFX_CELL_H + 2 * PANEL_PAD + UNDERLINE + 1;
    char line[96], stamp[32];
    lw_format_stamp(stamp, sizeof stamp, c);
    snprintf(line, sizeof line, "%s %s", stamp, TITLE);
    int ty = panel(s, (struct gfx_rect){MARGIN, MARGIN, panel_w, panel_h});
    /* The text stops short of the heartbeat's dots. */
    gfx_text(s, MARGIN + PANEL_PAD + 2, ty, line, strlen(line), C_TEXT, GFX_TRANSPARENT,
             MARGIN + panel_w - PANEL_PAD - 8 * 10 - GFX_CELL_W);
    return MARGIN + panel_h + SHADOW;
}

enum { BEAT_DOTS = 8, BEAT_DOT = 6, BEAT_STEP = 10 };

void lw_draw_heartbeat(struct gfx_surface *s, unsigned phase, int *lo, int *hi) {
    const int panel_w = s->width - 2 * MARGIN - SHADOW;
    const int right = MARGIN + panel_w - PANEL_PAD;
    const int y = MARGIN + PANEL_PAD + (GFX_CELL_H - BEAT_DOT) / 2;
    const int x0 = right - BEAT_DOTS * BEAT_STEP;
    /* Back and forth, so the motion reads at a glance. */
    unsigned at = phase % (2 * BEAT_DOTS - 2);
    if (at >= BEAT_DOTS)
        at = 2 * BEAT_DOTS - 2 - at;
    gfx_fill(s, (struct gfx_rect){x0, y, BEAT_DOTS * BEAT_STEP, BEAT_DOT}, C_PANEL);
    for (unsigned i = 0; i < BEAT_DOTS; i++)
        gfx_fill(s, (struct gfx_rect){x0 + (int)i * BEAT_STEP + (BEAT_STEP - BEAT_DOT), y, BEAT_DOT, BEAT_DOT},
                 i == at ? C_INPUT : C_FIELD);
    *lo = y;
    *hi = y + BEAT_DOT;
}

int lw_prompt_panel_top(const struct gfx_surface *s) {
    const int panel_h = GFX_CELL_H + 2 * PANEL_PAD + UNDERLINE + 1;
    return s->height - MARGIN - SHADOW - panel_h;
}

void lw_draw_prompt_panel(struct gfx_surface *s, const char *prompt, const char *text, size_t n) {
    const int W = s->width, H = s->height;
    const int panel_w = W - 2 * MARGIN - SHADOW;
    const int panel_h = GFX_CELL_H + 2 * PANEL_PAD + UNDERLINE + 1;
    const int py = lw_prompt_panel_top(s);
    gfx_fill(s, (struct gfx_rect){0, py, W, H - py}, C_BG);
    int ty = panel(s, (struct gfx_rect){MARGIN, py, panel_w, panel_h});
    const int right = MARGIN + panel_w - PANEL_PAD;
    int x = MARGIN + PANEL_PAD + 2;
    x += gfx_text(s, x, ty, prompt, strlen(prompt), C_TEXT, GFX_TRANSPARENT, right);
    const int fw = right - x - GFX_CELL_W;
    /* A line longer than the field shows its tail. */
    size_t room = (size_t)fw / GFX_CELL_W;
    size_t cells = gfx_utf8_cells(text, n);
    const char *p = text, *end = text + n;
    while (cells + 1 > room && p < end) {
        gfx_utf8_next(&p, end);
        cells--;
    }
    int end_x = field(s, x, ty, fw, p, (size_t)(end - p));
    if (end_x + GFX_CELL_W <= right)
        gfx_fill(s, (struct gfx_rect){end_x + 1, ty + 1, 2, GFX_CELL_H - 2}, C_INPUT);
}

const struct pad_palette lw_console_palette = {
    .bg = C_BG,
    .fg =
        {
            [PAD_NORMAL] = 0xD8D8D8,
            [PAD_DIM] = 0x909090,
            [PAD_STRONG] = 0xFFFFFF,
            [PAD_ERROR] = C_ERROR,
            [PAD_OK] = 0x6CC88C,
        },
    .rule = C_FIELD,
    .head_bg = C_PANEL,
    .head_fg = C_TEXT,
    .body_bg = C_PANEL,
    .body_fg = C_TEXT,
    .shadow = C_SHADOW,
};

void lw_draw_screen(struct gfx_surface *s, const struct lw_login *l, const struct lw_clock *c) {
    const int W = s->width, H = s->height;
    const int panel_w = W - 2 * MARGIN - SHADOW;
    const int panel_h = GFX_CELL_H + 2 * PANEL_PAD + UNDERLINE + 1;
    gfx_fill(s, (struct gfx_rect){0, 0, W, H}, C_BG);
    lw_draw_header(s, c);
    int ty;

    /* Login panel at the bottom. */
    const int py = H - MARGIN - SHADOW - panel_h;
    if (l->msg[0])
        gfx_text(s, MARGIN + PANEL_PAD + 2, py - 8 - GFX_CELL_H, l->msg, strlen(l->msg), C_ERROR,
                 GFX_TRANSPARENT, W - MARGIN);
    ty = panel(s, (struct gfx_rect){MARGIN, py, panel_w, panel_h});
    const int right = MARGIN + panel_w - PANEL_PAD;
    int x = MARGIN + PANEL_PAD + 2;
    const int fw = FIELD_CELLS * GFX_CELL_W;

    const char *first = l->change ? "new password: " : "login: ";
    const char *second = l->change ? "repeat: " : "password: ";
    x += gfx_text(s, x, ty, first, strlen(first), C_TEXT, GFX_TRANSPARENT, right);
    int login_end = l->change ? x : field(s, x, ty, fw, l->login, l->login_len);
    if (l->change)
        field(s, x, ty, fw, "", 0);
    x += fw + 2 * GFX_CELL_W;
    x += gfx_text(s, x, ty, second, strlen(second), C_TEXT, GFX_TRANSPARENT, right);
    field(s, x, ty, fw, "", 0); /* no echo: the field stays empty */

    int cursor_x = -1;
    if (l->field == LW_FIELD_LOGIN || l->field == LW_FIELD_NEW)
        cursor_x = login_end;
    else if (l->field == LW_FIELD_PASSWORD || l->field == LW_FIELD_REPEAT)
        cursor_x = x;
    if (cursor_x >= 0 && cursor_x + GFX_CELL_W <= right)
        gfx_fill(s, (struct gfx_rect){cursor_x + 1, ty + 1, 2, GFX_CELL_H - 2}, C_INPUT);
}

/* --- Plain mode (serial) -------------------------------------------- */

static void put(struct pad_sink *out, const char *s) {
    out->write(out->ctx, s, strlen(s));
}

void lw_plain_banner(struct pad_sink *out, const struct lw_clock *c) {
    char stamp[32];
    lw_format_stamp(stamp, sizeof stamp, c);
    char line[96];
    int n = snprintf(line, sizeof line, "%s %s", stamp, TITLE);
    char rule[97];
    if (n < 0)
        n = 0;
    if ((size_t)n > sizeof rule - 1)
        n = (int)sizeof rule - 1;
    memset(rule, '-', (size_t)n);
    rule[n] = 0;
    put(out, rule);
    put(out, "\n");
    put(out, line);
    put(out, "\n");
    put(out, rule);
    put(out, "\n\n");
}

void lw_plain_prompt(struct pad_sink *out, const struct lw_login *l) {
    if (l->msg[0]) {
        put(out, l->msg);
        put(out, "\n\n");
    }
    put(out, "login: ");
}

void lw_plain_react(struct pad_sink *out, const struct lw_login *l) {
    switch (l->last) {
    case LW_EV_NONE:
        break;
    case LW_EV_ECHO: {
        /* The character just appended is the login's last code point. */
        size_t i = l->login_len;
        while (i > 0 && ((unsigned char)l->login[i - 1] & 0xC0) == 0x80)
            i--;
        if (i > 0)
            i--;
        out->write(out->ctx, l->login + i, l->login_len - i);
        break;
    }
    case LW_EV_ERASE:
        put(out, "\b \b");
        break;
    case LW_EV_TO_PASSWORD:
        put(out, "\npassword: ");
        break;
    case LW_EV_TO_LOGIN:
        put(out, "\nlogin: ");
        out->write(out->ctx, l->login, l->login_len);
        break;
    case LW_EV_RESET:
        put(out, "\nlogin: ");
        break;
    case LW_EV_SUBMIT:
        put(out, "\n");
        break;
    case LW_EV_TO_NEW:
        if (l->msg[0]) {
            put(out, "\n");
            put(out, l->msg);
        }
        put(out, "\nnew password: ");
        break;
    case LW_EV_TO_REPEAT:
        put(out, "\nrepeat: ");
        break;
    }
}
