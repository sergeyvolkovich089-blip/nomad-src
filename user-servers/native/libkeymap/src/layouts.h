/* The tables behind nomad/keymap.h. */
#ifndef LIBKEYMAP_LAYOUTS_H
#define LIBKEYMAP_LAYOUTS_H

#include <stddef.h>
#include <stdint.h>

/* HID usages 0x04..0x38, then 0x64 (between the left Shift and Z) and 0x87. */
#define NK_FIRST 0x04
#define NK_LAST 0x38
#define NK_KEYS (NK_LAST - NK_FIRST + 3)

struct nk_layout {
    const char *id;
    const char *xkb_layout, *xkb_variant;
    const char *label, *name;
    bool latin;
    bool third; /* the right Alt is AltGr */
    uint16_t decimal;
    /* Alone, Shift, AltGr, AltGr with Shift. A combining mark is a dead key. */
    uint16_t keys[NK_KEYS][4];
};

extern const struct nk_layout nk_layouts[];
extern const size_t nk_layouts_count;
extern const uint16_t nk_compose[][3];
extern const size_t nk_compose_count;

#endif /* LIBKEYMAP_LAYOUTS_H */
