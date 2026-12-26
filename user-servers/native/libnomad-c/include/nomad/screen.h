/* nomad/screen.h: one full-screen picture through srv-display's master
 * door (DISPLAY.md): a buffer of the screen's size, drawn by the caller
 * and shown rectangle by rectangle. */
#ifndef NOMAD_SCREEN_H
#define NOMAD_SCREEN_H

#include <nomad/nm.h>
#include <nomad/proto/display.h>
#include <stdint.h>

/* Address space for the buffer: two windows of this size, so that a new
 * one can be drawn while the old is still on the output. */
#define NM_SCREEN_WINDOW UINT64_C(0x10000000)

struct nm_screen {
    struct nm_session session;
    struct nm_waiter *waiter;
    uint64_t wake_bit, lane; /* the wake lane's receiver (owned), 0 when none */
    uint32_t generation;     /* of the session, when the rest was read */
    uint64_t va;             /* of both windows */
    unsigned window;         /* the one in use */
    uint32_t *pixels;        /* nullptr until there is a screen */
    uint32_t width, height, pitch, format;
    uint64_t features;       /* NM_DISPLAY_FEATURE_* */
    uint32_t buffer, old, revision;
    uint64_t tag;
};

/* Connects; news about the screen wake `w` with `bit`. 0, or a negative
 * step. */
int nm_screen_open(struct nm_screen *s, uint64_t door, uint64_t ring_va, uint64_t buffer_va, struct nm_waiter *w,
                   uint64_t bit);

/* Reads what the screen is now and has a buffer that fits it: 0. 1: there
 * is no monitor. Negative: a step failed, ask again later. */
int nm_screen_look(struct nm_screen *s);

/* NM_DISPLAY_EVENT_* since the last ask; 0 without a wake. A server that
 * was restarted reads as a HOTPLUG. */
uint64_t nm_screen_events(struct nm_screen *s);

/* Shows a rectangle of the buffer: NM_DISPLAY_OK, a status, or UINT64_MAX
 * when the server did not answer. After E_STALE and the like: look, draw
 * everything, show again. */
uint64_t nm_screen_show(struct nm_screen *s, int x, int y, int w, int h);

/* SCREEN_GIVE: the screen goes to a master (0: the keeper). The answers
 * of nm_screen_show. */
uint64_t nm_screen_give(struct nm_screen *s, uint64_t to);

#endif /* NOMAD_SCREEN_H */
