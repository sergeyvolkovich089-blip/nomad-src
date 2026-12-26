/* The US keyboard layout over HID keyboard usages (page 7). */
#include "keymap.h"

#include <nomad/console.h>

#include <nomad/proto/term.h>

static const char plain[0x39] = {
    [0x04] = 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't',
    'u', 'v', 'w', 'x', 'y', 'z', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
    [0x2C] = ' ', '-', '=', '[', ']', '\\', [0x33] = ';', '\'', '`', ',', '.', '/',
};

static const char shifted[0x39] = {
    [0x04] = 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T',
    'U', 'V', 'W', 'X', 'Y', 'Z', '!', '@', '#', '$', '%', '^', '&', '*', '(', ')',
    [0x2C] = ' ', '_', '+', '{', '}', '|', [0x33] = ':', '"', '~', '<', '>', '?',
};

uint32_t con_us_character(uint32_t key, bool shift) {
    return key < sizeof plain ? (uint32_t)(unsigned char)(shift ? shifted[key] : plain[key]) : 0;
}

void lw_keys_init(struct lw_keys *k) { *k = (struct lw_keys){0}; }

uint32_t lw_keys_modifiers(const struct lw_keys *k) {
    return (k->lshift || k->rshift ? NM_TERM_MOD_SHIFT : 0) |
           (k->lctrl || k->rctrl ? NM_TERM_MOD_CTRL : 0) |
           (k->lalt || k->ralt ? NM_TERM_MOD_ALT : 0) |
           (k->lmeta || k->rmeta ? NM_TERM_MOD_META : 0) |
           (k->caps ? NM_TERM_MOD_CAPS : 0);
}

uint32_t lw_keys_layout(struct lw_keys *k, uint32_t usage, int32_t value) {
    if ((usage >> 16) != 7)
        return 0;
    uint32_t id = usage & 0xffff;
    bool down = value != 0;
    switch (id) {
    case 0xe0: k->lctrl = down; break;
    case 0xe1: k->lshift = down; break;
    case 0xe2: k->lalt = down; break;
    case 0xe3: k->lmeta = down; break;
    case 0xe4: k->rctrl = down; break;
    case 0xe5: k->rshift = down; break;
    case 0xe6: k->ralt = down; break;
    case 0xe7: k->rmeta = down; break;
    case 0x39:
        if (value == 1)
            k->caps = !k->caps;
        break;
    default:
        break;
    }
    bool shift = k->lshift || k->rshift;
    if (k->caps && id >= 0x04 && id <= 0x1d)
        shift = !shift;
    return con_us_character(id, shift);
}

enum lw_keycode lw_keys_feed(struct lw_keys *k, uint32_t usage, int32_t value, uint32_t *cp) {
    *cp = lw_keys_layout(k, usage, value);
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
    if (*cp == 0)
        return LW_K_NONE;
    if (k->lctrl || k->rctrl) {
        switch (plain[usage & 0xffff]) {
        case 'c': return LW_K_CANCEL;
        case 'z': return LW_K_SUSPEND;
        case 'u': return LW_K_KILL_LINE;
        case 'l': return LW_K_CLEAR;
        default: return LW_K_NONE;
        }
    }
    return LW_K_CHAR;
}
