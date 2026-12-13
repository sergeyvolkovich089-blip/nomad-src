/* libpad: the graphic renderer. Lines and fills are pixels; glyphs are
 * used only for the text inside. */
#include <nomad/gfx.h>
#include <nomad/pad.h>

#include <string.h>

const struct pad_palette pad_palette_default = {
    .bg = 0x000000,
    .fg =
        {
            [PAD_NORMAL] = 0xD0D0D0,
            [PAD_DIM] = 0x808080,
            [PAD_STRONG] = 0xFFFFFF,
            [PAD_ERROR] = 0xFF5050,
            [PAD_OK] = 0x60E060,
        },
    .rule = 0xA0A0A0,
    .head_bg = 0x303848,
    .head_fg = 0xFFFFFF,
    .body_bg = PAD_COLOR_NONE,
    .body_fg = PAD_COLOR_NONE,
    .shadow = PAD_COLOR_NONE,
};

enum {
    PAD_X = 6, /* text inset from a column line */
    PAD_Y = 2, /* text inset from a row line */
    ROW_H = GFX_CELL_H + 2 * PAD_Y,
    LINE = 1,
};

int pad_draw_text(struct gfx_surface *s, int x, int y, int max_w, enum pad_style style, const char *text,
                  const struct pad_palette *pal) {
    if ((unsigned)style >= PAD_STYLE_COUNT)
        style = PAD_NORMAL;
    gfx_text(s, x, y, text, strlen(text), (uint32_t)pal->fg[style], GFX_TRANSPARENT, x + max_w);
    return GFX_CELL_H;
}

int pad_draw_table(struct gfx_surface *s, int x, int y, int max_w, const struct pad_table *t,
                   const struct pad_palette *pal) {
    if (t->cols < 1 || t->rows < 1 || max_w < 1)
        return 0;
    int w[PAD_MAX_COLS];
    int total = LINE;
    for (int c = 0; c < t->cols; c++) {
        size_t cells = 0;
        for (int r = 0; r < t->rows; r++) {
            size_t n = pad_width(pad_table_cell(t, r, c));
            if (n > cells)
                cells = n;
        }
        if (cells > 4096)
            cells = 4096;
        w[c] = (int)cells * GFX_CELL_W + 2 * PAD_X;
        total += w[c] + LINE;
    }
    /* Too wide: take from the widest column until it fits; text that no
     * longer fits is cut at the column's edge. */
    const int min_w = GFX_CELL_W + 2 * PAD_X;
    while (total > max_w) {
        int widest = 0;
        for (int c = 1; c < t->cols; c++)
            if (w[c] > w[widest])
                widest = c;
        if (w[widest] <= min_w)
            break;
        int cut = total - max_w;
        if (cut > w[widest] - min_w)
            cut = w[widest] - min_w;
        w[widest] -= cut;
        total -= cut;
    }
    /* Minimum widths can still overrun max_w: the table is then drawn
     * cut at the common boundary - frame, background and text never
     * touch a pixel past x + max_w. */
    const int limit = total > max_w ? max_w : total;
    const int edge = x + limit;

    int height = t->rows * (ROW_H + LINE) + LINE;
    uint32_t rule = (uint32_t)pal->rule;
    int extra = 0;
    if (pal->shadow != PAD_COLOR_NONE) {
        int shadow_w = limit > PAD_SHADOW ? limit - PAD_SHADOW : 0;
        gfx_fill(s, (struct gfx_rect){x + PAD_SHADOW, y + PAD_SHADOW, shadow_w, height}, (uint32_t)pal->shadow);
        extra = PAD_SHADOW;
    }
    if (pal->body_bg != PAD_COLOR_NONE)
        gfx_fill(s, (struct gfx_rect){x, y, limit, height}, (uint32_t)pal->body_bg);
    const uint32_t body_fg =
        (uint32_t)(pal->body_fg != PAD_COLOR_NONE ? pal->body_fg : pal->fg[PAD_NORMAL]);
    gfx_fill(s, (struct gfx_rect){x, y, limit, ROW_H + 2 * LINE}, (uint32_t)pal->head_bg);
    gfx_frame(s, (struct gfx_rect){x, y, limit, height}, LINE, rule);
    for (int r = 0; r < t->rows; r++) {
        int ry = y + LINE + r * (ROW_H + LINE);
        if (r)
            gfx_hline(s, x, ry - LINE, limit, LINE, rule);
        uint32_t fg = r == 0 ? (uint32_t)pal->head_fg : body_fg;
        int cx = x + LINE;
        for (int c = 0; c < t->cols; c++) {
            if (cx >= edge)
                break; /* the column starts past the boundary */
            const char *cell = pad_table_cell(t, r, c);
            int inner = w[c] - 2 * PAD_X;
            int tx = cx + PAD_X;
            int text_w = (int)pad_width(cell) * GFX_CELL_W;
            if (t->align[c] == PAD_RIGHT && text_w < inner)
                tx += inner - text_w;
            int text_edge = cx + PAD_X + inner;
            if (text_edge > edge)
                text_edge = edge;
            gfx_text(s, tx, ry + PAD_Y, cell, strlen(cell), fg, GFX_TRANSPARENT, text_edge);
            cx += w[c];
            if (c + 1 < t->cols && cx < edge)
                gfx_vline(s, cx, y, height, LINE, rule);
            cx += LINE;
        }
    }
    return height + extra;
}
