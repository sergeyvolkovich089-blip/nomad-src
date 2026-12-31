/* liblogon: the keyboard of a login screen, seat0 and the secure
 * attention (Ctrl+Alt+Del) in one stream.
 *
 * srv-input sends the keys of the combination on a private lane as well,
 * and only there the press that completes them. The two streams are
 * merged in device order; the private one drives nothing but the secure
 * attention, the ordinary one everything else. */
#ifndef LIBLOGON_SEATS_H
#define LIBLOGON_SEATS_H

#include "keymap.h"

#include <nomad/nm.h>
#include <nomad/proto/input.h>
#include <stddef.h>

#define LW_KEY_BATCH 32

struct lw_seats {
    struct nm_seat owner; /* zeroed while the seat is somebody else's */
    struct nm_seat sas;
    struct lw_keys keys;
    struct { bool ctrl, alt, del; } attention;
};

struct lw_key_event {
    struct nm_input_event raw;
    bool reserved; /* from the private lane */
};

size_t lw_seats_poll(struct lw_seats *s, struct lw_key_event out[2 * LW_KEY_BATCH]);

/* One event of the private lane; true when it completes the combination. */
bool lw_seats_attention(struct lw_seats *s, const struct nm_input_event *ev);

/* Nothing is held down (a fresh start, or events were lost). */
void lw_seats_release(struct lw_seats *s);

/* What was typed until now is nobody's: a screen changes hands. */
void lw_seats_forget(struct lw_seats *s);

#endif /* LIBLOGON_SEATS_H */
