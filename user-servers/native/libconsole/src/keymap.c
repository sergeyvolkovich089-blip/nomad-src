/* See keymap.h. */
#include "keymap.h"

#include <nomad/console.h>

#include <nomad/proto/term.h>

uint32_t con_us_character(uint32_t key, bool shift) {
    return nk_layout_character(nk_layout_at(0), key, shift);
}

void lw_keys_init(struct lw_keys *k) { nk_keyboard_init(&k->board); }

void lw_keys_release(struct lw_keys *k) {
    if (!k->board.count)
        nk_keyboard_init(&k->board);
    nk_keyboard_release(&k->board);
    k->board.caps = false;
}

uint32_t lw_keys_modifiers(const struct lw_keys *k) {
    const uint32_t m = nk_modifiers(&k->board);
    return (m & NK_MOD_SHIFT ? NM_TERM_MOD_SHIFT : 0) | (m & NK_MOD_CONTROL ? NM_TERM_MOD_CTRL : 0) |
           (m & NK_MOD_ALT ? NM_TERM_MOD_ALT : 0) | (m & NK_MOD_SUPER ? NM_TERM_MOD_META : 0) |
           (m & NK_MOD_CAPS ? NM_TERM_MOD_CAPS : 0);
}

static struct nk_typed feed(struct lw_keys *k, uint32_t usage, int32_t value) {
    return (usage >> 16) == 7 ? nk_feed(&k->board, usage & 0xffff, value) : (struct nk_typed){};
}

uint32_t lw_keys_layout(struct lw_keys *k, uint32_t usage, int32_t value) {
    const struct nk_typed t = feed(k, usage, value);
    if (t.length)
        return t.text[t.length - 1];
    /* A terminal is told of Ctrl+C by the letter and the modifier. */
    const uint32_t mods = nk_modifiers(&k->board);
    if (!value || !(mods & (NK_MOD_CONTROL | NK_MOD_ALT)))
        return 0;
    return (mods & NK_MOD_SHIFT) && t.symbol >= 'a' && t.symbol <= 'z' ? t.symbol - 0x20 : t.symbol;
}

enum lw_keycode lw_keys_feed(struct lw_keys *k, uint32_t usage, int32_t value, uint32_t *cp) {
    const struct nk_typed t = feed(k, usage, value);
    *cp = t.length ? t.text[t.length - 1] : 0;
    if ((usage >> 16) != 7 || value != 1)
        return LW_K_NONE;
    switch (usage & 0xffff) {
    case 0x28:
    case 0x58:
        return LW_K_ENTER;
    case 0x29:
        return LW_K_ESCAPE;
    case 0x2a:
        return LW_K_BACKSPACE;
    }
    if (nk_modifiers(&k->board) & NK_MOD_CONTROL) {
        switch (t.symbol) {
        case 'c': return LW_K_CANCEL;
        case 'z': return LW_K_SUSPEND;
        case 'u': return LW_K_KILL_LINE;
        case 'l': return LW_K_CLEAR;
        }
        return LW_K_NONE;
    }
    return *cp ? LW_K_CHAR : LW_K_NONE;
}
