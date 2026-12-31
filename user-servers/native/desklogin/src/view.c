/* desklogin: see view.h. */
#include "view.h"
#include "font.h"

#include <stdio.h>
#include <string.h>

/* The desktop's own dark palette. */
enum : uint32_t {
    C_TOP = 0x1C2430,
    C_BOTTOM = 0x0F141B,
    C_CARD = 0x252E3B,
    C_EDGE = 0x3A4656,
    C_BOX = 0x18202A,
    C_ACCENT = 0x7798BD,
    C_BRIGHT = 0xE8EDF3,
    C_DIM = 0x93A0B0,
    C_DARK = 0x10161E,
    C_WARN = 0xEAA08C,
};

/* What DL_SETUP says above its fields. */
static const char *const setup_lines[] = {
    "Nobody has an account on this system yet.",
    "The first one is its owner's: it may change everything.",
};

/* Measures at the small size; `large` ones are half as big again. */
enum { CARD_W = 400, CARD_H = 300, CONFIRM_W = 440, CONFIRM_H = 270,
       SETUP_W = 460, SETUP_H = 400, MENU_H = 370, PAD = 28, BOX_H = 36, ROW_H = 40, RADIUS = 12, CLOCK_GAP = 48 };

struct layout {
    bool large;
    int card_x, card_y, card_w, card_h, pad;
    const struct dl_font *text, *title, *clock;
};

static int sized(const struct layout *l, int v) { return l->large ? v * 3 / 2 : v; }

static struct layout layout_of(const struct gfx_surface *s, const struct dl_view *v) {
    struct layout l = {.large = s->height >= 1000 && s->width >= 1400};
    l.text = dl_font(DL_TEXT, l.large);
    l.title = dl_font(DL_TITLE, l.large);
    l.clock = dl_font(DL_CLOCK, l.large);
    l.pad = sized(&l, PAD);
    l.card_w = sized(&l, CARD_W);
    l.card_h = sized(&l, CARD_H);
    if (v->page == DL_CONFIRM) { /* its lines above two fields */
        l.card_w = sized(&l, CONFIRM_W);
        l.card_h = sized(&l, CONFIRM_H) + (int)v->ask->count * (dl_font_height(l.text) + sized(&l, 4));
    }
    if (v->page == DL_MENU)
        l.card_h = sized(&l, MENU_H);
    if (v->page == DL_SETUP) {
        l.card_w = sized(&l, SETUP_W);
        l.card_h = sized(&l, SETUP_H);
    }
    l.card_x = (s->width - l.card_w) / 2;
    l.card_y = (s->height - l.card_h) / 2 + sized(&l, 40);
    return l;
}

static uint32_t between(uint32_t a, uint32_t b, int at, int of) {
    uint32_t mixed = 0;
    for (unsigned shift = 0; shift < 24; shift += 8) {
        const int x = (int)(a >> shift & 0xFF), y = (int)(b >> shift & 0xFF);
        mixed |= (uint32_t)(x + (y - x) * at / of) << shift;
    }
    return mixed;
}

static void background(struct gfx_surface *s, struct gfx_rect r) {
    for (int y = r.y; y < r.y + r.h; y++)
        gfx_fill(s, (struct gfx_rect){r.x, y, r.w, 1}, between(C_TOP, C_BOTTOM, y, s->height > 1 ? s->height - 1 : 1));
}

/* How much of the pixel (dx, dy) away from the corner's centre lies inside
 * the circle, 0..255; integer distances, four by four samples. */
static unsigned inside(int dx, int dy, int radius) {
    unsigned hits = 0;
    const int limit = radius * 8;
    for (int i = 1; i < 8; i += 2)
        for (int j = 1; j < 8; j += 2) {
            const int x = dx * 8 + i, y = dy * 8 + j;
            hits += x * x + y * y <= limit * limit;
        }
    return hits * 255 / 16;
}

static void rounded(struct gfx_surface *s, struct gfx_rect r, int radius, uint32_t rgb) {
    gfx_fill(s, (struct gfx_rect){r.x, r.y + radius, r.w, r.h - 2 * radius}, rgb);
    gfx_fill(s, (struct gfx_rect){r.x + radius, r.y, r.w - 2 * radius, radius}, rgb);
    gfx_fill(s, (struct gfx_rect){r.x + radius, r.y + r.h - radius, r.w - 2 * radius, radius}, rgb);
    for (int dy = 0; dy < radius; dy++)
        for (int dx = 0; dx < radius; dx++) {
            const unsigned cover = inside(dx, dy, radius);
            const int left = r.x + radius - 1 - dx, right = r.x + r.w - radius + dx;
            const int top = r.y + radius - 1 - dy, bottom = r.y + r.h - radius + dy;
            dl_blend(s, left, top, rgb, cover);
            dl_blend(s, right, top, rgb, cover);
            dl_blend(s, left, bottom, rgb, cover);
            dl_blend(s, right, bottom, rgb, cover);
        }
}

static void framed(struct gfx_surface *s, struct gfx_rect r, int radius, int edge, uint32_t line, uint32_t fill) {
    rounded(s, r, radius, line);
    rounded(s, (struct gfx_rect){r.x + edge, r.y + edge, r.w - 2 * edge, r.h - 2 * edge}, radius - edge, fill);
}

static void centred(struct gfx_surface *s, const struct dl_font *f, int middle, int y, const char *text, uint32_t rgb) {
    const size_t n = strlen(text);
    (void)dl_text(s, f, middle - dl_text_width(f, text, n) / 2, y, text, n, rgb, s->width);
}

/* --- The parts ----------------------------------------------------------- */

static struct gfx_rect draw_time(struct gfx_surface *s, const struct layout *l, const struct lw_clock *c) {
    static const char *const months[] = {"January", "February", "March",     "April",   "May",      "June",
                                         "July",    "August",   "September", "October", "November", "December"};
    char time[16], date[48];
    snprintf(time, sizeof time, "%02d:%02d", c->hour, c->min);
    snprintf(date, sizeof date, "%d %s %d", c->day, months[(c->mon + 11) % 12], c->year);
    const int h = dl_font_height(l->clock) + dl_font_height(l->text);
    struct gfx_rect r = {l->card_x, l->card_y - sized(l, CLOCK_GAP) - h, l->card_w, h};
    if (r.y < 0)
        return (struct gfx_rect){0};
    background(s, r);
    centred(s, l->clock, s->width / 2, r.y, time, C_BRIGHT);
    centred(s, l->text, s->width / 2, r.y + dl_font_height(l->clock), date, C_DIM);
    return r;
}

/* A label and a box with the text; `hidden`: a password, of which only
 * "something is typed" may be seen, not how much. */
static int field(struct gfx_surface *s, const struct layout *l, int y, const char *label, const char *text,
                 size_t n, bool hidden, bool active) {
    const int x = l->card_x + l->pad, w = l->card_w - 2 * l->pad, h = sized(l, BOX_H);
    const int line = dl_font_height(l->text), inset = sized(l, 12);
    (void)dl_text(s, l->text, x, y, label, strlen(label), C_DIM, x + w);
    y += line + sized(l, 4);
    framed(s, (struct gfx_rect){x, y, w, h}, sized(l, 6), active ? 2 : 1, active ? C_ACCENT : C_EDGE, C_BOX);
    static const char dots[] = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
    if (hidden) {
        text = dots;
        n = n ? sizeof dots - 1 : 0;
    }
    /* The end of a long name is what is being typed. */
    const int room = w - 2 * inset - 4;
    while (n > 0 && dl_text_width(l->text, text, n) > room) {
        do {
            text++;
            n--;
        } while (n > 0 && ((unsigned char)*text & 0xC0) == 0x80);
    }
    const int end = dl_text(s, l->text, x + inset, y + (h - line) / 2, text, n, C_BRIGHT, x + w - inset + 4);
    if (active)
        gfx_fill(s, (struct gfx_rect){end + 1, y + (h - line) / 2, sized(l, 2) > 2 ? 2 : 1, line}, C_BRIGHT);
    return y + h + sized(l, 14);
}

static void form_page(struct gfx_surface *s, const struct layout *l, const struct dl_view *v, int y) {
    const struct lw_login *f = v->form;
    const bool busy = f->field == LW_FIELD_BUSY;
    if (f->first) {
        /* Eight: the policy a new store starts with. The server checks. */
        y = field(s, l, y, "Your name: letters, digits, - and _", f->login, f->login_len, false,
                  f->field == LW_FIELD_LOGIN);
        y = field(s, l, y, "Password: at least 8 characters", "", f->fresh_len, true, f->field == LW_FIELD_NEW);
        (void)field(s, l, y, "Password again", "", f->again_len, true, f->field == LW_FIELD_REPEAT);
    } else if (f->change) {
        y = field(s, l, y, "New password", "", f->fresh_len, true, f->field == LW_FIELD_NEW);
        (void)field(s, l, y, "New password again", "", f->again_len, true, f->field == LW_FIELD_REPEAT);
    } else {
        if (!f->fixed)
            y = field(s, l, y, "Name", f->login, f->login_len, false, f->field == LW_FIELD_LOGIN);
        const char *label = v->page == DL_PASSWORD ? "Current password" : v->page == DL_CONFIRM ? "Your password" : "Password";
        (void)field(s, l, y, label, "", f->pass_len, true, f->field == LW_FIELD_PASSWORD);
    }
    const int line = dl_font_height(l->text), bottom = l->card_y + l->card_h - l->pad / 2 - line;
    const char *below = busy ? "One moment\u2026" : f->msg;
    centred(s, l->text, s->width / 2, bottom, below, busy ? C_DIM : C_WARN);
}

static void menu_page(struct gfx_surface *s, const struct layout *l, const struct dl_view *v, int y) {
    static const char *const names[DL_CHOICES] = {
        [DL_RETURN] = "Return to the desktop",
        [DL_LOCK] = "Lock the screen",
        [DL_CHANGE] = "Change the password",
        [DL_LOGOFF] = "Log off, unsaved work is lost",
        [DL_RESTART] = "Restart the computer",
        [DL_OFF] = "Turn the computer off",
    };
    const int x = l->card_x + l->pad, w = l->card_w - 2 * l->pad, h = sized(l, ROW_H);
    const int line = dl_font_height(l->text);
    for (unsigned i = 0; i < DL_CHOICES; i++, y += h + sized(l, 4)) {
        const bool chosen = i == (unsigned)v->chosen;
        if (chosen)
            rounded(s, (struct gfx_rect){x, y, w, h}, sized(l, 6), C_ACCENT);
        (void)dl_text(s, l->text, x + sized(l, 14), y + (h - line) / 2, names[i], strlen(names[i]),
                      chosen ? C_DARK : C_BRIGHT, x + w);
    }
}

struct gfx_rect dl_card(const struct gfx_surface *s, const struct dl_view *v) {
    const struct layout l = layout_of(s, v);
    return (struct gfx_rect){l.card_x, l.card_y, l.card_w, l.card_h};
}

static struct gfx_rect draw_card(struct gfx_surface *s, const struct layout *l, const struct dl_view *v) {
    const struct gfx_rect r = {l->card_x, l->card_y, l->card_w, l->card_h};
    background(s, r); /* under the round corners */
    framed(s, r, sized(l, RADIUS), 1, C_EDGE, C_CARD);
    const char *title = v->page == DL_LOGIN ? "Nomad" : v->page == DL_SETUP ? "Welcome to Nomad" : v->page == DL_CONFIRM ? v->ask->title : v->user ? v->user : "";
    int y = l->card_y + l->pad / 2 + sized(l, 4);
    centred(s, l->title, s->width / 2, y, title, C_BRIGHT);
    y += dl_font_height(l->title) + sized(l, 14);
    switch (v->page) {
    case DL_LOGIN:
    case DL_LOCKED:
    case DL_PASSWORD:
        form_page(s, l, v, y);
        break;
    case DL_SETUP:
        for (size_t i = 0; i < sizeof setup_lines / sizeof *setup_lines; i++, y += dl_font_height(l->text) + sized(l, 4))
            centred(s, l->text, s->width / 2, y, setup_lines[i], C_DIM);
        form_page(s, l, v, y + sized(l, 12));
        break;
    case DL_CONFIRM:
        for (unsigned i = 0; i < v->ask->count; i++, y += dl_font_height(l->text) + sized(l, 4))
            (void)dl_text(s, l->text, l->card_x + l->pad, y, v->ask->lines[i], strlen(v->ask->lines[i]), C_BRIGHT,
                          l->card_x + l->card_w - l->pad / 2);
        form_page(s, l, v, y + sized(l, 10));
        break;
    case DL_MENU:
        menu_page(s, l, v, y);
        break;
    case DL_WAIT:
        break;
    }
    if (v->line && (v->page == DL_WAIT || v->page == DL_MENU)) {
        const int line = dl_font_height(l->text);
        const int at = v->page == DL_WAIT ? l->card_y + (l->card_h - line) / 2 : l->card_y + l->card_h - line - sized(l, 8);
        centred(s, l->text, s->width / 2, at, v->line, C_DIM);
    }
    return r;
}

struct gfx_rect dl_draw(struct gfx_surface *s, const struct dl_view *v, enum dl_part part) {
    const struct layout l = layout_of(s, v);
    struct gfx_rect r = {0, 0, s->width, s->height};
    if (part == DL_TIME)
        return draw_time(s, &l, &v->clock);
    if (part == DL_CARD)
        r = draw_card(s, &l, v);
    else {
        background(s, r);
        (void)draw_time(s, &l, &v->clock);
        (void)draw_card(s, &l, v);
    }
    /* A screen smaller than the card shows its middle. */
    const int x1 = r.x + r.w < s->width ? r.x + r.w : s->width, y1 = r.y + r.h < s->height ? r.y + r.h : s->height;
    r.x = r.x > 0 ? r.x : 0;
    r.y = r.y > 0 ? r.y : 0;
    r.w = x1 - r.x;
    r.h = y1 - r.y;
    return r;
}
