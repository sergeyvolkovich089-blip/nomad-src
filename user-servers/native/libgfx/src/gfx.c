/* libgfx: clipped primitives and 8x16 text over a linear surface. */
#include <nomad/gfx.h>

extern const uint32_t gfx_font_ranges[][2];
extern const int gfx_font_range_count;
extern const uint8_t gfx_font_glyphs[][16];

uint32_t gfx_pixel(const struct gfx_surface *s, uint32_t rgb) {
    rgb &= 0x00FFFFFFu;
    if (s->format == GFX_FMT_XBGR8888)
        return ((rgb & 0xFFu) << 16) | (rgb & 0xFF00u) | ((rgb >> 16) & 0xFFu);
    return rgb;
}

/* Cuts r to the surface; false when nothing is left. */
static bool clip(const struct gfx_surface *s, struct gfx_rect *r) {
    if (r->w <= 0 || r->h <= 0)
        return false;
    long x0 = r->x, y0 = r->y, x1 = (long)r->x + r->w, y1 = (long)r->y + r->h;
    if (x0 < 0)
        x0 = 0;
    if (y0 < 0)
        y0 = 0;
    if (x1 > s->width)
        x1 = s->width;
    if (y1 > s->height)
        y1 = s->height;
    if (x0 >= x1 || y0 >= y1)
        return false;
    *r = (struct gfx_rect){(int)x0, (int)y0, (int)(x1 - x0), (int)(y1 - y0)};
    return true;
}

void gfx_fill(struct gfx_surface *s, struct gfx_rect r, uint32_t rgb) {
    if (!clip(s, &r))
        return;
    uint32_t px = gfx_pixel(s, rgb);
    for (int y = r.y; y < r.y + r.h; y++) {
        uint32_t *row = s->base + (size_t)y * s->pitch;
        for (int x = r.x; x < r.x + r.w; x++)
            row[x] = px;
    }
}

void gfx_hline(struct gfx_surface *s, int x, int y, int w, int thick, uint32_t rgb) {
    gfx_fill(s, (struct gfx_rect){x, y, w, thick}, rgb);
}

void gfx_vline(struct gfx_surface *s, int x, int y, int h, int thick, uint32_t rgb) {
    gfx_fill(s, (struct gfx_rect){x, y, thick, h}, rgb);
}

void gfx_frame(struct gfx_surface *s, struct gfx_rect r, int thick, uint32_t rgb) {
    if (thick <= 0 || r.w <= 0 || r.h <= 0)
        return;
    if (2 * thick >= r.w || 2 * thick >= r.h) {
        gfx_fill(s, r, rgb);
        return;
    }
    gfx_hline(s, r.x, r.y, r.w, thick, rgb);
    gfx_hline(s, r.x, r.y + r.h - thick, r.w, thick, rgb);
    gfx_vline(s, r.x, r.y + thick, r.h - 2 * thick, thick, rgb);
    gfx_vline(s, r.x + r.w - thick, r.y + thick, r.h - 2 * thick, thick, rgb);
}

const uint8_t *gfx_glyph(uint32_t cp) {
    unsigned base = 0;
    for (int i = 0; i < gfx_font_range_count; i++) {
        uint32_t lo = gfx_font_ranges[i][0], hi = gfx_font_ranges[i][1];
        if (cp >= lo && cp < hi)
            return gfx_font_glyphs[base + (cp - lo)];
        base += hi - lo;
    }
    return nullptr;
}

uint32_t gfx_utf8_next(const char **p, const char *end) {
    const unsigned char *u = (const unsigned char *)*p;
    size_t left = (size_t)(end - *p);
    unsigned char c = u[0];
    int len;
    uint32_t cp, min;
    if (c < 0x80) {
        *p += 1;
        return c;
    } else if ((c & 0xE0) == 0xC0) {
        len = 2, cp = c & 0x1F, min = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
        len = 3, cp = c & 0x0F, min = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
        len = 4, cp = c & 0x07, min = 0x10000;
    } else {
        *p += 1;
        return 0xFFFD;
    }
    if (left < (size_t)len) {
        *p += 1;
        return 0xFFFD;
    }
    for (int i = 1; i < len; i++) {
        if ((u[i] & 0xC0) != 0x80) {
            *p += 1;
            return 0xFFFD;
        }
        cp = (cp << 6) | (u[i] & 0x3F);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp < 0xE000)) {
        *p += 1;
        return 0xFFFD;
    }
    *p += len;
    return cp;
}

size_t gfx_utf8_cells(const char *s, size_t n) {
    const char *p = s, *end = s + n;
    size_t cells = 0;
    while (p < end) {
        gfx_utf8_next(&p, end);
        cells++;
    }
    return cells;
}

static void draw_glyph(struct gfx_surface *s, int x, int y, const uint8_t *g, uint32_t fg, uint32_t bg) {
    uint32_t pf = gfx_pixel(s, fg), pb = gfx_pixel(s, bg);
    bool opaque = bg != GFX_TRANSPARENT;
    for (int row = 0; row < GFX_CELL_H; row++) {
        int py = y + row;
        if (py < 0 || py >= s->height)
            continue;
        uint32_t *line = s->base + (size_t)py * s->pitch;
        for (int col = 0; col < GFX_CELL_W; col++) {
            int px = x + col;
            if (px < 0 || px >= s->width)
                continue;
            if (g[row] & (0x80u >> col))
                line[px] = pf;
            else if (opaque)
                line[px] = pb;
        }
    }
}

int gfx_text(struct gfx_surface *s, int x, int y, const char *utf8, size_t n, uint32_t fg, uint32_t bg,
             int max_x) {
    const char *p = utf8, *end = utf8 + n;
    int start = x;
    while (p < end && x + GFX_CELL_W <= max_x) {
        uint32_t cp = gfx_utf8_next(&p, end);
        const uint8_t *g = gfx_glyph(cp);
        if (!g)
            g = gfx_glyph('?');
        draw_glyph(s, x, y, g, fg, bg);
        x += GFX_CELL_W;
    }
    return x - start;
}
