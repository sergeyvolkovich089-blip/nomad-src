/* Smooth letters for the login screen: tables font/make.py has drawn. */
#ifndef DESKLOGIN_FONT_H
#define DESKLOGIN_FONT_H

#include <nomad/gfx.h>
#include <stddef.h>

/* A table, little-endian: "NMF1", the line's height and its baseline (u16
 * each), the number of glyphs (u32); the glyphs by code point, 20 bytes
 * each: the code point and where its pixels begin (u32), its place from
 * the pen and the line's top (i16), its size and advance (u16), nothing
 * (u16); then the coverage, a byte per pixel. */
struct dl_font {
    const unsigned char *data;
    size_t size;
};

enum dl_font_name { DL_TEXT, DL_TITLE, DL_CLOCK, DL_FONTS };

/* The letters for a screen of this height. */
const struct dl_font *dl_font(enum dl_font_name name, bool large);

int dl_font_height(const struct dl_font *f);
/* The width of `n` bytes of UTF-8. */
int dl_text_width(const struct dl_font *f, const char *text, size_t n);
/* Draws over what is there; (x, y) is the line's top left corner. Letters
 * that would cross `max_x` are left out. Returns the x past the text. */
int dl_text(struct gfx_surface *s, const struct dl_font *f, int x, int y, const char *text, size_t n, uint32_t rgb,
            int max_x);

/* `rgb` over the pixel in proportion to `cover` (0..255). */
void dl_blend(struct gfx_surface *s, int x, int y, uint32_t rgb, unsigned cover);

#endif /* DESKLOGIN_FONT_H */
