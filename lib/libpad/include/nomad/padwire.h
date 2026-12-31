/* nomad/padwire.h: pad records on the ring of include/proto/pad.nidl.
 *
 * Both halves live here and touch only memory, so the host tests run
 * them on a heap buffer: the producer (a program's libpad, through
 * pad_open_wire) and the consumer (the console, pad_wire_take, which
 * replays records into its own pad). The transport around the ring,
 * OPEN and KICK, is padconsole.h on the program side and the console's
 * own code on the provider side.
 *
 * The ring is shared with the other process: the consumer copies each
 * record out before it parses it, and treats every header word as
 * hostile (a bad one ends the session, never reads out of bounds). */
#ifndef NOMAD_PADWIRE_H
#define NOMAD_PADWIRE_H

#include <nomad/pad.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Stamps a fresh ring (the provider, at OPEN). `capacity` is the frame
 * size minus NM_PAD_DATA_OFFSET, rounded down to 8. */
void pad_ring_stamp(struct pad_ring *r, size_t frame_bytes);

/* Checks a ring the provider granted (the client, after OPEN): magic,
 * version and a capacity that fits `frame_bytes`. 0 or -1. */
int pad_ring_check(struct pad_ring *r, size_t frame_bytes);

/* --- The producer ------------------------------------------------------- */

enum pad_put {
    PAD_PUT_OK,
    PAD_PUT_FULL,   /* no room until the consumer moves tail */
    PAD_PUT_CLOSED, /* the consumer stopped reading */
};

/* Appends one record (payload `len` bytes, len <= RECORD_MAX - 8) and
 * publishes it. Sets kick_pending; returns *kick = true when this call
 * moved it from 0 to 1 (the caller then sends EVENT_KICK). */
enum pad_put pad_ring_put(struct pad_ring *r, unsigned kind, unsigned arg, const void *payload, size_t len,
                          bool *kick);

/* A producer about to wait for room: sets room_wanted (the consumer
 * clears it and sends ROOM_WORD once tail moves). Returns the tail seen
 * after setting it, so the caller re-checks before it sleeps. */
uint64_t pad_ring_want_room(struct pad_ring *r);

/* Records onto the ring. Long text travels as several records, each
 * cut at RECORD_MAX on a UTF-8 boundary; table cells are cut so that a
 * row fits one record. */
void pad_open_wire(struct pad *p, struct pad_ring ring, struct pad_wire_io io);

/* --- The consumer -------------------------------------------------------- */

#define PAD_PROMPT_MAX 96

/* The consumer's state between drains: a table being assembled, a
 * question waiting for its answer. */
struct pad_reader {
    int cols;        /* the open table's columns, 0 when none */
    long rows;       /* rows taken into it */
    long dropped;    /* rows past max_rows */
    long max_rows;   /* the provider's cap on one table */
    bool broken;     /* a malformed record ended the session */
    bool asking;     /* KIND_ASK waits for pad_ring_answer */
    bool secret;     /* its line must not be shown */
    char prompt[PAD_PROMPT_MAX];
};

void pad_reader_init(struct pad_reader *rd, long max_rows);

/* Takes up to `budget` records published on the ring and replays them
 * into `out`; consumed bytes go back to the producer through tail.
 * Clears kick_pending first. Returns the records taken, or -1 once the
 * ring is malformed (the ring is then marked closed). */
long pad_wire_take(struct pad_ring *r, struct pad_reader *rd, struct pad *out, long budget);

/* Answers the open question with `len` bytes (at most ANSWER_MAX), or
 * with none (`text` null); the caller then sends ROOM_WORD. A visible
 * line joins the transcript. */
void pad_ring_answer(struct pad_ring *r, struct pad_reader *rd, struct pad *out, const char *text, size_t len);

/* The producer's side: takes the answer out of the ring and wipes it
 * there. -1 while there is none, -2 when the user gave none, else the
 * length; `buf` is NUL-terminated (a longer answer reads as none). */
int pad_ring_take_answer(struct pad_ring *r, char *buf, size_t cap);

/* The consumer's half of room_wanted: true when a producer waits for
 * room (the flag is cleared; the caller sends ROOM_WORD). */
bool pad_ring_room_claim(struct pad_ring *r);

/* The session ends: a table left open is shown as far as it got, the
 * ring is marked closed. */
void pad_reader_finish(struct pad_ring *r, struct pad_reader *rd, struct pad *out);

/* The program behind the ring is replaced: shows what it left, and stamps
 * the ring for the next one. */
void pad_ring_restart(struct pad_ring *r, struct pad_reader *rd, struct pad *out, size_t frame_bytes);

/* Internal to libpad: the wire backend's record emitters. */
void pad__wire_text(struct pad *p, enum pad_style style, const char *line, size_t n);
void pad__wire_table(struct pad *p, const struct pad_table *t);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_PADWIRE_H */
