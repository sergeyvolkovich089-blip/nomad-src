/* desklogin: see font.h. */
#include "font.h"

enum { HEAD = 12, GLYPH = 20 };

static const unsigned char text_15[] = {
#embed "../font/text-15.font"
};
static const unsigned char text_20[] = {
#embed "../font/text-20.font"
};
static const unsigned char title_24[] = {
#embed "../font/title-24.font"
};
static const unsigned char title_32[] = {
#embed "../font/title-32.font"
};
static const unsigned char clock_64[] = {
#embed "../font/clock-64.font"
};
static const unsigned char clock_96[] = {
#embed "../font/clock-96.font"
};

const struct dl_font *dl_font(enum dl_font_name name, bool large) {
    static const struct dl_font fonts[DL_FONTS][2] = {
        [DL_TEXT] = {{text_15, sizeof text_15}, {text_20, sizeof text_20}},
        [DL_TITLE] = {{title_24, sizeof title_24}, {title_32, sizeof title_32}},
        [DL_CLOCK] = {{clock_64, sizeof clock_64}, {clock_96, sizeof clock_96}},
    };
    return &fonts[name][large];
}

static unsigned u16(const unsigned char *p) { return p[0] | (unsigned)p[1] << 8; }
static uint32_t u32(const unsigned char *p) { return u16(p) | (uint32_t)u16(p + 2) << 16; }
static int i16(const unsigned char *p) {
    int v = (int)u16(p);
    return v < 0x8000 ? v : v - 0x10000;
}

int dl_font_height(const struct dl_font *f) { return (int)u16(f->data + 4); }

static const unsigned char *find(const struct dl_font *f, uint32_t cp) {
    size_t low = 0, high = u32(f->data + 8);
    while (low < high) {
        size_t middle = (low + high) / 2;
        const unsigned char *g = f->data + HEAD + middle * GLYPH;
        if (u32(g) == cp)
            return g;
        if (u32(g) < cp)
            low = middle + 1;
        else
            high = middle;
    }
    return cp == '?' ? nullptr : find(f, '?');
}

int dl_text_width(const struct dl_font *f, const char *text, size_t n) {
    int width = 0;
    for (const char *p = text, *end = text + n; p < end;) {
        const unsigned char *g = find(f, gfx_utf8_next(&p, end));
        width += g ? (int)u16(g + 16) : 0;
    }
    return width;
}

void dl_blend(struct gfx_surface *s, int x, int y, uint32_t rgb, unsigned cover) {
    if (x < 0 || y < 0 || x >= s->width || y >= s->height || cover == 0)
        return;
    uint32_t *at = &s->base[(size_t)y * s->pitch + (size_t)x];
    const uint32_t over = gfx_pixel(s, rgb), under = *at;
    uint32_t mixed = 0;
    for (unsigned shift = 0; shift < 24; shift += 8) {
        const uint32_t a = under >> shift & 0xFF, b = over >> shift & 0xFF;
        mixed |= (a * (255 - cover) + b * cover + 127) / 255 << shift;
    }
    *at = mixed;
}

int dl_text(struct gfx_surface *s, const struct dl_font *f, int x, int y, const char *text, size_t n, uint32_t rgb,
            int max_x) {
    const unsigned char *pixels = f->data + HEAD + (size_t)u32(f->data + 8) * GLYPH;
    for (const char *p = text, *end = text + n; p < end;) {
        const unsigned char *g = find(f, gfx_utf8_next(&p, end));
        if (!g)
            continue;
        const int advance = (int)u16(g + 16), w = (int)u16(g + 12), h = (int)u16(g + 14);
        if (x + advance > max_x)
            break;
        const unsigned char *cover = pixels + u32(g + 4);
        for (int row = 0; row < h; row++)
            for (int column = 0; column < w; column++)
                dl_blend(s, x + i16(g + 8) + column, y + i16(g + 10) + row, rgb, *cover++);
        x += advance;
    }
    return x;
}
