/* Keyboard layouts: from the keys of a keyboard (HID usages, page 7) to what
 * they type. One table for the desktop, the console and the login screens.
 *
 *     struct nk_keyboard k;
 *     nk_keyboard_init(&k);
 *     nk_keyboard_setup(&k, "us,ua,de:nodeadkeys", NK_SWITCH_ALT_SHIFT);
 *     const struct nk_typed t = nk_feed(&k, usage & 0xFFFF, value);
 *     for (unsigned i = 0; i < t.length; ++i)
 *         put(t.text[i]);
 *
 * A shortcut is asked by `t.symbol`: the letter a key has in the user's own
 * Latin layout, whatever layout is active, so Ctrl+C is Ctrl+C in Ukrainian.
 */
#ifndef NOMAD_KEYMAP_H
#define NOMAD_KEYMAP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nk_layout;

/* Every layout there is, in the order of a list to choose from. */
size_t nk_layout_count(void);
const struct nk_layout *nk_layout_at(size_t index);
/* By id ("us", "de:nodeadkeys"); null when there is no such. */
const struct nk_layout *nk_layout_find(const char *id, size_t length);
const char *nk_layout_id(const struct nk_layout *layout);
/* "Ukrainian", and the two letters an indicator shows. */
const char *nk_layout_name(const struct nk_layout *layout);
const char *nk_layout_label(const struct nk_layout *layout);
/* What the X keyboard database calls it, for apps that bring their own. */
const char *nk_layout_xkb(const struct nk_layout *layout);
const char *nk_layout_xkb_variant(const struct nk_layout *layout);
/* What `key` types: level 0 alone, 1 with Shift, 2 with AltGr, 3 with both.
 * 0: nothing; 0x300..0x36F: a dead key. */
uint32_t nk_layout_character(const struct nk_layout *layout, uint32_t key, unsigned level);

/* How the user goes from one layout to the next. Two modifiers count when
 * they are let go with no key in between, so Ctrl+Shift+C stays a shortcut. */
enum nk_switch {
    NK_SWITCH_NONE,
    NK_SWITCH_ALT_SHIFT,
    NK_SWITCH_CTRL_SHIFT,
    NK_SWITCH_SUPER_SPACE,
    NK_SWITCH_CAPS, /* Caps Lock itself is then Shift+Caps Lock */
};
/* "alt_shift", "ctrl_shift", "super_space", "caps", "none"; else ALT_SHIFT. */
enum nk_switch nk_switch_named(const char *name);

#define NK_MOD_SHIFT 0x01u
#define NK_MOD_CONTROL 0x02u
#define NK_MOD_ALT 0x04u
#define NK_MOD_SUPER 0x08u
#define NK_MOD_CAPS 0x10u
#define NK_MOD_NUM 0x20u
#define NK_MOD_ALTGR 0x40u /* chooses a character, makes no shortcut */

#define NK_LAYOUTS_MAX 8

struct nk_keyboard {
    const struct nk_layout *layouts[NK_LAYOUTS_MAX];
    uint8_t count, active;
    uint8_t switch_by;
    uint8_t held;  /* the eight modifier keys, usage 0xE0 first */
    uint8_t chord; /* two modifiers are down and nothing else was pressed */
    bool caps, num;
    uint16_t dead; /* the dead key that waits for its letter */
};

struct nk_typed {
    uint32_t text[2]; /* two when a dead key does not go with the letter */
    uint8_t length;
    bool switched;   /* the layout is another one now */
    bool consumed;   /* the key was the switch: nobody else's business */
    uint32_t symbol; /* the key's letter for shortcuts, 0 for keys without one */
};

void nk_keyboard_init(struct nk_keyboard *k); /* US, nothing held */
/* `layouts`: ids with commas; unknown ones are left out, and with none left it
 * is "us". What is held stays held; the active layout stays if it is there. */
void nk_keyboard_setup(struct nk_keyboard *k, const char *layouts, enum nk_switch by);
/* Keys whose release will not come: modifiers and the dead key, not the locks. */
void nk_keyboard_release(struct nk_keyboard *k);
/* One key: `value` 1 pressed, 2 repeated, 0 released. */
struct nk_typed nk_feed(struct nk_keyboard *k, uint32_t key, int32_t value);
uint32_t nk_modifiers(const struct nk_keyboard *k);
void nk_choose(struct nk_keyboard *k, unsigned index); /* the layout in front */
uint32_t nk_symbol(const struct nk_keyboard *k, uint32_t key);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_KEYMAP_H */
