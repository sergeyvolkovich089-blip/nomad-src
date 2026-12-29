/* The keys of a console and of a login screen: what nomad/keymap.h types, and
 * the few keys a line editor knows. */
#ifndef LIBCONSOLE_KEYMAP_H
#define LIBCONSOLE_KEYMAP_H

#include <nomad/keymap.h>

#include <stdint.h>

struct lw_keys {
    struct nk_keyboard board;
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

/* A fresh keyboard with the US layout. */
void lw_keys_init(struct lw_keys *k);
/* Nothing is held and no lock is on; the layouts stay. */
void lw_keys_release(struct lw_keys *k);

uint32_t lw_keys_modifiers(const struct lw_keys *k);

/* One event: `usage` (page << 16 | id) and its value (1 down, 0 up). The
 * first gives the character alone, for a terminal, which gets every key. */
uint32_t lw_keys_layout(struct lw_keys *k, uint32_t usage, int32_t value);
enum lw_keycode lw_keys_feed(struct lw_keys *k, uint32_t usage, int32_t value, uint32_t *cp);

#endif /* LIBCONSOLE_KEYMAP_H */
