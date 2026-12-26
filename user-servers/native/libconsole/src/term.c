#include "term.h"

#include <string.h>

#define C_BG 0x000000
#define C_TEXT 0xD8D8D8
#define C_CURSOR 0xFFFFFF
#define GAP 2 /* rows between records */

static void mark(struct lw_term *t, int lo, int hi) {
    if (lo < t->dirty_lo)
        t->dirty_lo = lo;
    if (hi > t->dirty_hi)
        t->dirty_hi = hi;
}

void lw_term_init(struct lw_term *t, struct gfx_surface *s, uint32_t *work, int top, int bottom) {
    *t = (struct lw_term){.s = s, .top = top, .bottom = bottom, .x = 12, .w = s->width - 24};
    t->work = (struct gfx_surface){
        .base = work, .pitch = (size_t)s->width, .width = s->width, .height = bottom - top, .format = s->format};
    t->y = top;
    t->pal = &pad_palette_default;
    t->dirty_lo = s->height;
    t->dirty_hi = 0;
}

void lw_term_clear(struct lw_term *t) {
    gfx_fill(t->s, (struct gfx_rect){0, t->top, t->s->width, t->bottom - t->top}, C_BG);
    t->y = t->top;
    mark(t, t->top, t->bottom);
}

/* Makes room for h rows at t->y, scrolling the area up. */
static void room(struct lw_term *t, int h) {
    if (h > t->bottom - t->top)
        h = t->bottom - t->top;
    int over = t->y + h - t->bottom;
    if (over <= 0)
        return;
    struct gfx_surface *s = t->s;
    for (int row = t->top; row < t->bottom - over; row++)
        memmove(s->base + (size_t)row * s->pitch, s->base + (size_t)(row + over) * s->pitch,
                (size_t)s->width * sizeof(uint32_t));
    gfx_fill(s, (struct gfx_rect){0, t->bottom - over, s->width, over}, C_BG);
    t->y -= over;
    mark(t, t->top, t->bottom);
}

/* Copies h rows of the work strip onto the screen at t->y. */
static void place(struct lw_term *t, int h) {
    if (h <= 0)
        return;
    if (h > t->work.height)
        h = t->work.height;
    room(t, h + GAP);
    for (int row = 0; row < h; row++)
        memcpy(t->s->base + (size_t)(t->y + row) * t->s->pitch, t->work.base + (size_t)row * t->work.pitch,
               (size_t)t->s->width * sizeof(uint32_t));
    mark(t, t->y, t->y + h + GAP);
    gfx_fill(t->s, (struct gfx_rect){0, t->y + h, t->s->width, GAP}, C_BG);
    t->y += h + GAP;
}

static void clear_work(struct lw_term *t) {
    gfx_fill(&t->work, (struct gfx_rect){0, 0, t->work.width, t->work.height}, C_BG);
}

void lw_term_text(struct lw_term *t, enum pad_style style, const char *line) {
    clear_work(t);
    int h = pad_draw_text(&t->work, t->x, 0, t->w, style, line, t->pal);
    place(t, h > 0 ? h : GFX_CELL_H);
}

void lw_term_table(struct lw_term *t, const struct pad_table *table) {
    clear_work(t);
    int h = pad_draw_table(&t->work, t->x, 1, t->w - PAD_SHADOW, table, t->pal);
    place(t, h + 2);
}

void lw_term_input(struct lw_term *t, const char *prompt, const char *line, size_t n) {
    room(t, GFX_CELL_H + GAP);
    struct gfx_surface *s = t->s;
    gfx_fill(s, (struct gfx_rect){0, t->y, s->width, GFX_CELL_H}, C_BG);
    int right = t->x + t->w;
    int x = t->x + gfx_text(s, t->x, t->y, prompt, strlen(prompt), C_TEXT, GFX_TRANSPARENT, right);
    /* A line longer than the screen shows its tail. */
    size_t room_cells = (size_t)(right - x) / GFX_CELL_W;
    size_t cells = gfx_utf8_cells(line, n);
    const char *p = line, *end = line + n;
    while (cells + 1 > room_cells && p < end) {
        gfx_utf8_next(&p, end);
        cells--;
    }
    x += gfx_text(s, x, t->y, p, (size_t)(end - p), C_TEXT, GFX_TRANSPARENT, right);
    if (x + GFX_CELL_W <= right)
        gfx_fill(s, (struct gfx_rect){x + 1, t->y + 1, 2, GFX_CELL_H - 2}, C_CURSOR);
    mark(t, t->y, t->y + GFX_CELL_H);
}

bool lw_term_take_dirty(struct lw_term *t, int *lo, int *hi) {
    if (t->dirty_lo >= t->dirty_hi)
        return false;
    *lo = t->dirty_lo;
    *hi = t->dirty_hi;
    t->dirty_lo = t->s->height;
    t->dirty_hi = 0;
    return true;
}

static void on_text(void *ctx, enum pad_style style, const char *line) { lw_term_text(ctx, style, line); }
static void on_table(void *ctx, const struct pad_table *table) { lw_term_table(ctx, table); }

struct pad_records lw_term_records(struct lw_term *t) {
    return (struct pad_records){.text = on_text, .table = on_table, .ctx = t};
}
