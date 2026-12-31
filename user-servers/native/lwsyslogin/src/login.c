/* lwsyslogin core: the login form's two renderers. */
#include "login.h"
#include "panel.h"

#include <nomad/gfx.h>
#include <nomad/pad.h>

#include <stdio.h>
#include <string.h>

static const char TITLE[] = "NOMAD Low Level user IO";

void lw_format_stamp(char *buf, size_t n, const struct lw_clock *c) {
    snprintf(buf, n, "%d.%d.%d %d.%02d", c->day, c->mon, c->year, c->hour, c->min);
}

/* --- The framebuffer screen ----------------------------------------- */

enum { FIELD_CELLS = 24 };

int lw_draw_header(struct gfx_surface *s, const struct lw_clock *c) {
    const int panel_w = s->width - 2 * MARGIN - SHADOW;
    const int panel_h = GFX_CELL_H + 2 * PANEL_PAD + UNDERLINE + 1;
    char line[96], stamp[32];
    lw_format_stamp(stamp, sizeof stamp, c);
    snprintf(line, sizeof line, "%s %s", stamp, TITLE);
    int ty = lw_panel(s, (struct gfx_rect){MARGIN, MARGIN, panel_w, panel_h});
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
    ty = lw_panel(s, (struct gfx_rect){MARGIN, py, panel_w, panel_h});
    const int right = MARGIN + panel_w - PANEL_PAD;
    int x = MARGIN + PANEL_PAD + 2;
    const int fw = FIELD_CELLS * GFX_CELL_W;

    const char *first = l->change ? "new password: " : "login: ";
    const char *second = l->change ? "repeat: " : "password: ";
    x += gfx_text(s, x, ty, first, strlen(first), C_TEXT, GFX_TRANSPARENT, right);
    int login_end = l->change ? x : lw_field(s, x, ty, fw, l->login, l->login_len);
    if (l->change)
        lw_field(s, x, ty, fw, "", 0);
    x += fw + 2 * GFX_CELL_W;
    x += gfx_text(s, x, ty, second, strlen(second), C_TEXT, GFX_TRANSPARENT, right);
    lw_field(s, x, ty, fw, "", 0); /* no echo: the field stays empty */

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
