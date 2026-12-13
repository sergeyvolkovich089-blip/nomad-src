/* nomad/gfx.h: drawing into a linear 32-bit framebuffer.
 *
 * The console's real graphics: rules, frames, fills and bars are drawn
 * as pixels, and characters are used only for text (8x16 glyphs, ASCII
 * and Cyrillic). Layout code may still think in character cells
 * (GFX_CELL_W x GFX_CELL_H), but nothing is drawn with box-drawing
 * glyphs.
 *
 * Every primitive clips to the surface; a rectangle partly or wholly
 * outside is cut, never an error. Colors are 0xRRGGBB; the surface's
 * format decides the byte order in memory. ISO C only, no allocation. */
#ifndef NOMAD_GFX_H
#define NOMAD_GFX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Pixel formats, the bootloader's FB_FMT_* values. */
#define GFX_FMT_XRGB8888 1 /* in memory: B, G, R, X */
#define GFX_FMT_XBGR8888 2 /* in memory: R, G, B, X */

#define GFX_CELL_W 8
#define GFX_CELL_H 16

/* As a text background: draw only the glyph's set pixels. */
#define GFX_TRANSPARENT 0xFF000000u

struct gfx_surface {
    uint32_t *base;
    size_t pitch; /* row step, in pixels */
    int width, height;
    uint8_t format;
};

struct gfx_rect {
    int x, y, w, h;
};

/* The pixel word for 0xRRGGBB in the surface's format. */
uint32_t gfx_pixel(const struct gfx_surface *s, uint32_t rgb);

void gfx_fill(struct gfx_surface *s, struct gfx_rect r, uint32_t rgb);

/* A frame of `thick` pixels inside the rectangle's edge. */
void gfx_frame(struct gfx_surface *s, struct gfx_rect r, int thick, uint32_t rgb);

void gfx_hline(struct gfx_surface *s, int x, int y, int w, int thick, uint32_t rgb);
void gfx_vline(struct gfx_surface *s, int x, int y, int h, int thick, uint32_t rgb);

/* The glyph of a code point: 16 rows, bit 7 the leftmost pixel. NULL if
 * the font lacks it. */
const uint8_t *gfx_glyph(uint32_t cp);

/* Draws n bytes of UTF-8 at (x, y), the glyph cell's top-left corner.
 * A missing glyph or a malformed byte draws '?'. Stops before a glyph
 * that would start at or past `max_x` (pass the surface width for no
 * limit); a glyph that starts before it is drawn, cut at `max_x` —
 * the boundary's own pixels stay as they were. Returns the pixels
 * advanced. */
int gfx_text(struct gfx_surface *s, int x, int y, const char *utf8, size_t n, uint32_t fg, uint32_t bg,
             int max_x);

/* Decodes one code point from [*p, end) and advances *p. A malformed or
 * truncated sequence yields U+FFFD and consumes one byte. */
uint32_t gfx_utf8_next(const char **p, const char *end);

/* Code points in n bytes of UTF-8: the text's width in cells. */
size_t gfx_utf8_cells(const char *s, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_GFX_H */
