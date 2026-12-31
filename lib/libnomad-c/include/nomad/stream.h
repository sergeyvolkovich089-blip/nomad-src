/* nomad/stream.h: a connection between two processes - bytes both ways and
 * capabilities with them (include/proto/stream.nidl). What a UNIX socket is to a
 * Linux program.
 *
 * Nothing here waits, except nm_stream_connect up to its deadline: a call
 * takes or gives what it can. To wait, give the connection a waiter: its
 * bit is set when bytes, room, a capability or the peer's end arrive.
 * A connection is one thread's at a time; the owner locks. */
#ifndef NOMAD_STREAM_H
#define NOMAD_STREAM_H

#include <nomad/nm.h>
#include <nomad/proto/stream.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The desktop's public door this program was started with (its manifest
 * grants the service "wayland"), or 0. */
uint64_t nm_stream_desktop_door(void);
/* The channel a server of srv-init's listens on (a reference), or 0. */
uint64_t nm_stream_own_door(void);

/* The frame a client makes: 128 KiB, 62 KiB each way. */
#define NM_STREAM_ORDER 5u
/* The largest frame a server takes, and the address span both ends need. */
#define NM_STREAM_SPAN (UINT64_C(256) * 1024)
/* Capabilities that may wait for their message. */
#define NM_STREAM_CAPS 64u

/* One direction. `ctl` and `data` lie in memory the peer writes too. */
struct nm_stream_ring {
    struct nm_stream_ring_ctl *ctl;
    unsigned char *data;
    uint64_t capacity;
};

/* The two rings of a mapped frame. `make`: stamp it first (the client).
 * 0, or -1: too small, or not such a frame. */
int nm_stream_rings(void *base, size_t len, int make, struct nm_stream_ring *c2s, struct nm_stream_ring *s2c);
/* Bytes moved, or -1 when the peer broke the positions. */
int64_t nm_stream_ring_write(struct nm_stream_ring *r, const void *src, size_t n);
int64_t nm_stream_ring_read(struct nm_stream_ring *r, void *dst, size_t n);

struct nm_stream {
    struct nm_stream_ring tx, rx;
    uint64_t va;
    size_t len;       /* mapped bytes at va; 0 until the frame is here */
    uint64_t inbox;   /* our channel (owned) */
    uint64_t door;    /* the peer's (a reference) */
    uint64_t frame;   /* the client's own frame, else NM_VOID_CAP */
    uint64_t peer;    /* the badge the client connected with (a server's side) */
    uint64_t caps[NM_STREAM_CAPS];
    unsigned caps_first, caps_count;
    int gone;         /* the peer left or broke the rules */
};

/* Connects through a public door. `va`: NM_STREAM_SPAN free bytes. The
 * waiter keeps watching the connection afterwards. 0, or -1. */
int nm_stream_connect(struct nm_stream *s, uint64_t door, uint64_t dialect, uint64_t va, struct nm_waiter *w,
                      uint64_t bit, uint64_t deadline);

/* A server: the next CONNECT waiting in the listening channel (`owned`
 * tells which kind of capability it is). 1 and the three words, or 0. */
struct nm_stream_caller {
    uint64_t sender; /* the caller's own: nm_stream_accept or _refuse takes it */
    uint64_t badge;
    uint64_t dialect;
};
int nm_stream_listen(uint64_t listener, int owned, struct nm_stream_caller *caller);
void nm_stream_refuse(const struct nm_stream_caller *caller, uint64_t why);
/* Answers; the frame comes later, and until then the stream has neither
 * bytes nor room. 0, or -1 (the caller is let go). */
int nm_stream_accept(struct nm_stream *s, const struct nm_stream_caller *caller, uint64_t va, struct nm_waiter *w,
                     uint64_t bit);

/* Bytes taken (0: no room, the waiter will say), or -1: the peer is gone. */
int64_t nm_stream_write(struct nm_stream *s, const void *src, size_t n);
/* Bytes given (0: none now), or -1: none, and none will come. */
int64_t nm_stream_read(struct nm_stream *s, void *dst, size_t n);
/* Sends a capability; `mode` is how it travels (NM_CAP_MOVE_REF spends the
 * caller's reference, only when the answer is 1). Send a message's
 * capabilities before its bytes. 1, 0: no room now, or -1. */
int nm_stream_send_cap(struct nm_stream *s, uint64_t cap, int mode);
/* The next capability received (a reference, now the caller's). 1 or 0. */
int nm_stream_take_cap(struct nm_stream *s, uint64_t *cap);

/* Says goodbye and frees everything the connection holds. */
void nm_stream_close(struct nm_stream *s);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_STREAM_H */
