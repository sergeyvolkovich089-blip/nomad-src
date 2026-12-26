/* The console's look: see panel.h. */
#include "panel.h"

#include <nomad/pad.h>
#include <string.h>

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

int lw_panel(struct gfx_surface *s, struct gfx_rect r) {
    gfx_fill(s, (struct gfx_rect){r.x + SHADOW, r.y + SHADOW, r.w, r.h}, C_SHADOW);
    gfx_fill(s, r, C_PANEL);
    return r.y + PANEL_PAD;
}

int lw_field(struct gfx_surface *s, int x, int y, int w, const char *text, size_t n) {
    gfx_hline(s, x, y + GFX_CELL_H + 1, w, UNDERLINE, C_FIELD);
    return x + gfx_text(s, x, y, text, n, C_INPUT, GFX_TRANSPARENT, x + w - GFX_CELL_W);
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
    int ty = lw_panel(s, (struct gfx_rect){MARGIN, py, panel_w, panel_h});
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
    int end_x = lw_field(s, x, ty, fw, p, (size_t)(end - p));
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
