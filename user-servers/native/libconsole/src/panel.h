/* The console's look: white panels with a green shadow on black, the
 * input line at the bottom, and the line itself as it is typed. */
#ifndef LIBCONSOLE_PANEL_H
#define LIBCONSOLE_PANEL_H

#include <nomad/gfx.h>
#include <stddef.h>
#include <stdint.h>

enum : uint32_t {
    C_BG = 0x000000,
    C_PANEL = 0xFFFFFF,   /* the header and login panels' fill */
    C_SHADOW = 0x3C8C5A,  /* their greenish drop shadow */
    C_TEXT = 0x101010,    /* text on a panel */
    C_INPUT = 0x000000,   /* typed text and the cursor */
    C_FIELD = 0x909090,   /* an input field's underline */
    C_ERROR = 0xFF5050,   /* the message, on the black field */
};

enum {
    MARGIN = 8,
    SHADOW = 4,     /* shadow offset, right and down */
    PANEL_PAD = 6,  /* text inset inside a panel */
    UNDERLINE = 2,
};

/* A white panel with its shadow; returns the text's y. */
int lw_panel(struct gfx_surface *s, struct gfx_rect r);
/* An input field at (x, y): its text (clipped to the field) over a gray
 * underline. Returns the x just past the text, for the cursor. */
int lw_field(struct gfx_surface *s, int x, int y, int w, const char *text, size_t n);

/* The input line, in the login panel's style at the bottom: the prompt,
 * the gray-underlined field with the text's tail, the cursor. */
void lw_draw_prompt_panel(struct gfx_surface *s, const char *prompt, const char *text, size_t n);
/* The first row of that panel (the transcript ends above it). */
int lw_prompt_panel_top(const struct gfx_surface *s);

/* The console's pad palette: tables as white panels with the green
 * shadow and gray rules, text in the screen's colors. */
extern const struct pad_palette lw_console_palette;

/* Adds a code point to a NUL-terminated line of `*len` bytes (at most
 * `cap` without the NUL), or drops the last one. */
bool lw_text_append(char *buf, size_t *len, size_t cap, uint32_t cp);
void lw_text_erase(char *buf, size_t *len);

#endif /* LIBCONSOLE_PANEL_H */
