/* liblogon: see seats.h. */
#include "seats.h"

#include <string.h>

size_t lw_seats_poll(struct lw_seats *s, struct lw_key_event out[2 * LW_KEY_BATCH]) {
    struct nm_input_event ordinary[LW_KEY_BATCH], reserved[LW_KEY_BATCH];
    size_t n = nm_seat_poll(&s->owner, ordinary, LW_KEY_BATCH);
    size_t m = nm_seat_poll(&s->sas, reserved, LW_KEY_BATCH);
    size_t i = 0, j = 0;
    while (i < n || j < m) {
        bool sas = i == n || (j < m && (reserved[j].time_ns < ordinary[i].time_ns ||
            (reserved[j].time_ns == ordinary[i].time_ns && reserved[j].seq < ordinary[i].seq)));
        size_t index = i + j;
        out[index].reserved = sas;
        out[index].raw = sas ? reserved[j++] : ordinary[i++];
    }
    return n + m;
}

bool lw_seats_attention(struct lw_seats *s, const struct nm_input_event *ev) {
    bool armed = s->attention.ctrl && s->attention.alt && s->attention.del;
    switch (ev->usage) {
    case 0x700e0: s->attention.ctrl = ev->value != 0; break;
    case 0x700e2: s->attention.alt = ev->value != 0; break;
    case 0x7004c: s->attention.del = ev->value != 0; break;
    default: break;
    }
    return !armed && s->attention.ctrl && s->attention.alt && s->attention.del;
}

void lw_seats_release(struct lw_seats *s) {
    lw_keys_release(&s->keys);
    memset(&s->attention, 0, sizeof s->attention);
}

void lw_seats_forget(struct lw_seats *s) {
    struct lw_key_event discarded[2 * LW_KEY_BATCH];
    for (unsigned i = 0; i < 128 && lw_seats_poll(s, discarded) > 0; ++i) {}
    lw_seats_release(s);
}
