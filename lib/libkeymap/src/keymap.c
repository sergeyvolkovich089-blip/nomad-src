#include <nomad/keymap.h>

#include "layouts.h"

#include <string.h>

enum {
    CONTROLS = 0x11, /* bits of `held` */
    SHIFTS = 0x22,
    LEFT_ALT = 0x04,
    RIGHT_ALT = 0x40,
    SUPERS = 0x88,
    KEY_SPACE = 0x2C,
    KEY_CAPS = 0x39,
    KEY_NUM = 0x53,
    KEY_CONTROL = 0xE0, /* the first modifier */
};

size_t nk_layout_count(void) { return nk_layouts_count; }
const struct nk_layout *nk_layout_at(size_t index) { return index < nk_layouts_count ? &nk_layouts[index] : nullptr; }
const char *nk_layout_id(const struct nk_layout *l) { return l->id; }
const char *nk_layout_name(const struct nk_layout *l) { return l->name; }
const char *nk_layout_label(const struct nk_layout *l) { return l->label; }
const char *nk_layout_xkb(const struct nk_layout *l) { return l->xkb_layout; }
const char *nk_layout_xkb_variant(const struct nk_layout *l) { return l->xkb_variant; }

const struct nk_layout *nk_layout_find(const char *id, size_t length) {
    for (size_t i = 0; i < nk_layouts_count; ++i)
        if (strlen(nk_layouts[i].id) == length && memcmp(nk_layouts[i].id, id, length) == 0)
            return &nk_layouts[i];
    return nullptr;
}

enum nk_switch nk_switch_named(const char *name) {
    static const char *const names[] = {"none", "alt_shift", "ctrl_shift", "super_space", "caps"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; ++i)
        if (strcmp(name, names[i]) == 0)
            return (enum nk_switch)i;
    return NK_SWITCH_ALT_SHIFT;
}

uint32_t nk_layout_character(const struct nk_layout *l, uint32_t key, unsigned level) {
    size_t row;
    if (key >= NK_FIRST && key <= NK_LAST)
        row = key - NK_FIRST;
    else if (key == 0x64)
        row = NK_KEYS - 2;
    else if (key == 0x87)
        row = NK_KEYS - 1;
    else
        return 0;
    return level < 4 ? l->keys[row][level] : 0;
}

void nk_keyboard_init(struct nk_keyboard *k) {
    *k = (struct nk_keyboard){.num = true};
    nk_keyboard_setup(k, "us", NK_SWITCH_ALT_SHIFT);
}

void nk_keyboard_setup(struct nk_keyboard *k, const char *layouts, enum nk_switch by) {
    const struct nk_layout *const before = k->count ? k->layouts[k->active] : nullptr;
    k->count = k->active = k->chord = 0;
    k->dead = 0;
    k->switch_by = (uint8_t)by;
    for (const char *p = layouts; *p && k->count < NK_LAYOUTS_MAX;) {
        while (*p == ' ' || *p == ',')
            ++p;
        size_t n = 0;
        while (p[n] && p[n] != ',' && p[n] != ' ')
            ++n;
        const struct nk_layout *l = nk_layout_find(p, n);
        for (unsigned i = 0; i < k->count && l; ++i)
            if (k->layouts[i] == l)
                l = nullptr;
        if (l) {
            if (l == before)
                k->active = k->count;
            k->layouts[k->count++] = l;
        }
        p += n;
    }
    if (!k->count)
        k->layouts[k->count++] = nk_layouts;
}

void nk_keyboard_release(struct nk_keyboard *k) {
    k->held = k->chord = 0;
    k->dead = 0;
}

void nk_choose(struct nk_keyboard *k, unsigned index) {
    if (index < k->count && index != k->active) {
        k->active = (uint8_t)index;
        k->dead = 0;
    }
}

uint32_t nk_modifiers(const struct nk_keyboard *k) {
    const bool third = k->layouts[k->active]->third;
    return (k->held & SHIFTS ? NK_MOD_SHIFT : 0) | (k->held & CONTROLS ? NK_MOD_CONTROL : 0) |
           (k->held & (LEFT_ALT | (third ? 0 : RIGHT_ALT)) ? NK_MOD_ALT : 0) |
           (k->held & SUPERS ? NK_MOD_SUPER : 0) | (k->caps ? NK_MOD_CAPS : 0) | (k->num ? NK_MOD_NUM : 0) |
           (third && (k->held & RIGHT_ALT) ? NK_MOD_ALTGR : 0);
}

uint32_t nk_symbol(const struct nk_keyboard *k, uint32_t key) {
    const struct nk_layout *l = k->layouts[k->active];
    for (unsigned i = 0; i < k->count && !l->latin; ++i)
        l = k->layouts[i];
    if (!l->latin)
        l = nk_layouts;
    const uint32_t c = nk_layout_character(l, key, 0);
    /* A letter with a mark or a dead key names no shortcut; its place does. */
    return c >= 0x80 ? nk_layout_character(nk_layouts, key, 0) : c;
}

/* The capital of a letter Caps Lock meets without a pair of its own. */
static uint32_t capital(uint32_t c) {
    if ((c >= 'a' && c <= 'z') || (c >= 0xE0 && c <= 0xFE && c != 0xF7) || (c >= 0x430 && c <= 0x44F) ||
        (c >= 0x3B1 && c <= 0x3C9 && c != 0x3C2))
        return c - 0x20;
    if (c >= 0x450 && c <= 0x45F)
        return c - 0x50;
    if (c == 0xFF)
        return 0x178;
    if (c == 0x131)
        return 'I';
    if ((c >= 0x100 && c <= 0x137 && c != 0x130) || (c >= 0x14A && c <= 0x177) || (c >= 0x460 && c <= 0x481) ||
        (c >= 0x48A && c <= 0x4BF) || (c >= 0x4D0 && c <= 0x52F) || (c >= 0x218 && c <= 0x21B))
        return c & ~1u;
    if ((c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17E))
        return c & 1 ? c : c - 1;
    return c;
}

static uint32_t compose(uint32_t mark, uint32_t letter) {
    for (size_t i = 0; i < nk_compose_count; ++i)
        if (nk_compose[i][0] == mark && nk_compose[i][1] == letter)
            return nk_compose[i][2];
    return 0;
}

static uint32_t keypad(const struct nk_keyboard *k, uint32_t key) {
    switch (key) {
    case 0x54: return '/';
    case 0x55: return '*';
    case 0x56: return '-';
    case 0x57: return '+';
    case 0x62: return k->num ? '0' : 0;
    case 0x63: return k->num ? k->layouts[k->active]->decimal : 0;
    default: return key >= 0x59 && key <= 0x61 && k->num ? '1' + (key - 0x59) : 0;
    }
}

static bool next_layout(struct nk_keyboard *k) {
    if (k->count < 2)
        return false;
    nk_choose(k, (k->active + 1u) % k->count);
    return true;
}

static struct nk_typed modifier(struct nk_keyboard *k, uint32_t key, int32_t value) {
    struct nk_typed out = {};
    const uint8_t bit = (uint8_t)(1u << (key - KEY_CONTROL));
    const uint8_t first = k->switch_by == NK_SWITCH_ALT_SHIFT ? LEFT_ALT | RIGHT_ALT : CONTROLS;
    const bool pair = k->switch_by == NK_SWITCH_ALT_SHIFT || k->switch_by == NK_SWITCH_CTRL_SHIFT;
    if (value == 1) {
        k->held |= bit;
        k->chord = pair && (k->held & first) && (k->held & SHIFTS) && !(k->held & ~(first | SHIFTS));
    } else if (value == 0) {
        k->held &= (uint8_t)~bit;
        if (k->chord) {
            k->chord = 0;
            out.switched = next_layout(k);
        }
    }
    return out;
}

struct nk_typed nk_feed(struct nk_keyboard *k, uint32_t key, int32_t value) {
    struct nk_typed out = {};
    if (key >= KEY_CONTROL && key < KEY_CONTROL + 8)
        return modifier(k, key, value);
    out.symbol = nk_symbol(k, key);
    if (value == 0)
        return out;
    k->chord = 0;
    if (key == KEY_CAPS) {
        if (value == 1 && k->switch_by == NK_SWITCH_CAPS && !(k->held & SHIFTS)) {
            out.switched = next_layout(k);
            out.consumed = true;
        } else if (value == 1) {
            k->caps = !k->caps;
        }
        return out;
    }
    if (key == KEY_NUM) {
        k->num ^= value == 1;
        return out;
    }
    if (key == KEY_SPACE && k->switch_by == NK_SWITCH_SUPER_SPACE && (k->held & SUPERS) && k->count > 1) {
        out.switched = value == 1 && next_layout(k);
        out.consumed = true;
        return out;
    }
    const uint32_t mods = nk_modifiers(k);
    if (mods & (NK_MOD_CONTROL | NK_MOD_ALT | NK_MOD_SUPER))
        return out;

    const struct nk_layout *const l = k->layouts[k->active];
    const bool own_third = nk_layout_character(l, key, 2) || nk_layout_character(l, key, 3);
    const unsigned third = (mods & NK_MOD_ALTGR) && own_third ? 2 : 0;
    const unsigned shift = mods & NK_MOD_SHIFT ? 1 : 0;
    uint32_t c = nk_layout_character(l, key, third + shift);
    if (k->caps && c) {
        const uint32_t low = nk_layout_character(l, key, third), high = nk_layout_character(l, key, third + 1);
        c = high && low != high && capital(low) == high ? (shift ? low : high) : capital(c);
    }
    if (!c)
        c = keypad(k, key);
    if (!c)
        return out;

    const uint32_t dead = k->dead;
    if (c >= 0x300 && c <= 0x36F) {
        if (value == 2)
            return out; /* held a little too long */
        if (dead != c) {
            k->dead = (uint16_t)c;
            if (dead && (out.text[0] = compose(dead, ' ')) != 0)
                out.length = 1;
            return out;
        }
        c = ' '; /* twice the same: the mark alone */
    }
    k->dead = 0;
    if (dead) {
        const uint32_t made = compose(dead, c), alone = compose(dead, ' ');
        if (made) {
            c = made;
        } else if (alone) {
            out.text[out.length++] = alone;
        }
    }
    out.text[out.length++] = c;
    return out;
}
