/* libnomad-c: the native C layer of the system's own programs.
 *
 * What libc keeps internal (it is ISO C only), the system programs get
 * here: the boot tranche, the session transport to a server (the
 * client half of libnomad/src/session.rs), frames and mappings, a
 * sleep, and the clients of the services the console speaks (srv-input
 * seat0, srv-auth LOGON).
 *
 * Single-threaded: one call in flight per session. */
#ifndef NOMAD_NM_H
#define NOMAD_NM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- The tranche ------------------------------------------------------ */

#define NM_ROLE_SELF_AS 1
#define NM_ROLE_POOL 2
#define NM_ROLE_SERVICE 8
#define NM_ROLE_DISPLAY 17

struct nm_entry {
    uint64_t kind, handle, badge, aux;
};

/* The nth (0-based) entry with `role` and, when badge != 0, that badge;
 * NULL when absent. */
const struct nm_entry *nm_tranche_find(uint64_t role, uint64_t badge, unsigned nth);

/* A four-letter tag word, as the brands and roles are written. */
#define NM_TAG(a, b, c, d) \
    ((uint64_t)(uint8_t)(a) | (uint64_t)(uint8_t)(b) << 8 | (uint64_t)(uint8_t)(c) << 16 | (uint64_t)(uint8_t)(d) << 24)

/* --- Memory -------------------------------------------------------------- */

/* A fresh owned frame of 2^order pages from the pool; < 0 on failure. */
int64_t nm_frame_alloc(unsigned order);
/* Maps a frame (owned when `owned`, else a reference) read-write at va
 * with the cache type NOMAD_MAP_CACHE_*. 0 or a negative kernel code. */
int64_t nm_map(uint64_t frame, int owned, uint64_t va, unsigned cache);
void nm_unmap(uint64_t va, uint64_t len);

/* Sleeps about `ms` milliseconds. */
void nm_sleep_ms(unsigned ms);

/* The kernel log console: one line, cut to the log's budget. */
void nm_log(const char *line);

/* --- Sessions ---------------------------------------------------------- */

struct nm_session {
    uint64_t door;  /* the connection's own sender (ACCEPT's), or the service sender */
    int own_door;   /* door is ACCEPT's: ours to destroy */
    uint64_t reply; /* our reply channel (owned) */
    uint64_t ring;  /* the owned frame backing the shared ring */
    uint64_t ring_va;
    uint64_t seq;
};

/* How a request's cap travels (per slot). */
#define NM_CAP_MOVE_REF 0   /* a reference, moved (the default) */
#define NM_CAP_COPY_OWNED 1 /* an owned frame, copied: both sides keep it */
#define NM_CAP_MOVE_OWNED 2 /* an owned frame, moved */

/* Connects to the server behind `door`; the session's ring maps at
 * ring_va (two pages). 0, or -1. */
int nm_session_open(struct nm_session *s, uint64_t door, uint64_t ring_va);

/* Disconnects and frees local resources. The caller still owns the door. */
void nm_session_close(struct nm_session *s);

/* One call: data[4] out, caps[4] (NM_VOID_CAP-padded) with their modes,
 * reply[4] back (the server's data words). 0, or -1 on a transport
 * failure. Reply caps beyond `reply_cap` (may be NULL) are dropped. */
int nm_session_call(struct nm_session *s, const uint64_t data[4], const uint64_t caps[4], const int modes[4],
                    uint64_t reply[4], uint64_t *reply_cap);

/* --- srv-input seat0 ---------------------------------------------------- */

struct nm_input_event;

struct nm_seat {
    struct nm_session owner;
    uint64_t ring_va; /* the client event ring (order 4) */
    uint64_t capacity;
};

/* Takes seat0: SEAT_ASSIGN through the admin door (moving one owner
 * cap), then OPEN_SEAT through the other owner door with a fresh ring
 * mapped at ring_va. 0, or the failing step's negative number. */
int nm_seat_open(struct nm_seat *seat, uint64_t admin_door, uint64_t owner_assign, uint64_t owner_door,
                 uint64_t session_va, uint64_t ring_va);

/* Subscribes without reassigning the seat (e.g. the SAS holder). */
int nm_seat_subscribe(struct nm_seat *seat, uint64_t door, uint64_t session_va, uint64_t ring_va);

/* Takes up to `max` events from the ring; returns how many. */
size_t nm_seat_poll(struct nm_seat *seat, struct nm_input_event *out, size_t max);

/* --- srv-auth ------------------------------------------------------------ */

#define NM_AUTH_NAME_MAX 15
#define NM_AUTH_CRED_MAX 64

/* LOGON: the name inline, the password in a fresh frame (wiped from
 * our side before it moves). Returns the auth status (0 = ok) or -1 on a
 * transport failure; *session gets the session id. */
int64_t nm_auth_logon(struct nm_session *auth, const char *name, const char *pass, size_t pass_len,
                      uint64_t scratch_va, uint64_t *session);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_NM_H */
