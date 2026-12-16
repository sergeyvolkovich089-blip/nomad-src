/* The console's keyboard: HID usages to keys, US layout. */
#ifndef LWSYSLOGIN_KEYMAP_H
#define LWSYSLOGIN_KEYMAP_H

#include <stdint.h>

struct lw_keys {
    bool lshift, rshift, lctrl, rctrl, lalt, ralt, lmeta, rmeta, caps;
};

enum lw_keycode {
    LW_K_NONE,
    LW_K_CHAR, /* *cp holds the character */
    LW_K_ENTER,
    LW_K_BACKSPACE,
    LW_K_ESCAPE,
    LW_K_CANCEL,    /* Ctrl+C */
    LW_K_SUSPEND,   /* Ctrl+Z */
    LW_K_KILL_LINE, /* Ctrl+U */
    LW_K_CLEAR,     /* Ctrl+L */
};

uint32_t lw_keys_layout(struct lw_keys *k, uint32_t usage, int32_t value);
uint32_t lw_keys_modifiers(const struct lw_keys *k);

void lw_keys_init(struct lw_keys *k);

/* One event: `usage` (page << 16 | id) and its value (1 down, 0 up). */
enum lw_keycode lw_keys_feed(struct lw_keys *k, uint32_t usage, int32_t value, uint32_t *cp);

#endif /* LWSYSLOGIN_KEYMAP_H */
