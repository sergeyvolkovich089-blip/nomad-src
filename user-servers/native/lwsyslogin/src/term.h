/* The shell screen of lwsyslogin: a transcript of pad records drawn with
 * pixels (text lines in their styles, tables with real grid lines),
 * scrolling up as it fills, and the input line at its end. */
#ifndef LWSYSLOGIN_TERM_H
#define LWSYSLOGIN_TERM_H

#include <nomad/gfx.h>
#include <nomad/pad.h>
#include <stddef.h>

struct lw_term {
    struct gfx_surface *s;   /* the whole screen (a back buffer) */
    struct gfx_surface work; /* a scratch strip the size of the area */
    int top, bottom;         /* the transcript area's rows [top, bottom) */
    int x, w;                /* its columns */
    int y;                   /* where the next record goes */
    int dirty_lo, dirty_hi;  /* rows changed since the last take */
    const struct pad_palette *pal; /* pad_palette_default unless set */
};

/* `work` must hold width * (bottom - top) pixels. */
void lw_term_init(struct lw_term *t, struct gfx_surface *s, uint32_t *work, int top, int bottom);
void lw_term_clear(struct lw_term *t);

void lw_term_text(struct lw_term *t, enum pad_style style, const char *line);
void lw_term_table(struct lw_term *t, const struct pad_table *table);

/* Draws the input line (prompt, text, cursor) at the transcript's end,
 * without advancing; Enter commits it with lw_term_text. */
void lw_term_input(struct lw_term *t, const char *prompt, const char *line, size_t n);

/* The changed row band since the last call; false when nothing. */
bool lw_term_take_dirty(struct lw_term *t, int *lo, int *hi);

/* A pad whose records land on this screen. */
struct pad_records lw_term_records(struct lw_term *t);

#endif /* LWSYSLOGIN_TERM_H */
