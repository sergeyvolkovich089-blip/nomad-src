/* nomad/session.h: talking to a Nomad server from any language that can
 * call C.
 *
 * A server's protocol is four request words, up to four capabilities,
 * and a reply of four words and up to four capabilities. The generated
 * headers in nomad/proto/ build and read those words for each server
 * (one per .nidl schema in user-servers/proto). This header moves them.
 * The implementation is libposix; posix_init or posix_init_full must
 * have run first.
 *
 *     #include <nomad/session.h>
 *     #include <nomad/proto/timer.h>
 *
 *     int64_t s = nomad_session_open(timer_service_cap);
 *     struct nm_timer_time_now_request rq = { .tag = 1 };
 *     uint64_t d[4], c[4];
 *     nm_timer_time_now_request_encode(&rq, d, c);
 *     if (nomad_session_call(s, d, c, d, c) == 0) {
 *         struct nm_timer_time_now_reply r;
 *         nm_timer_time_now_reply_decode(&r, d, c);
 *         if (r.tag == rq.tag && r.status == NM_TIMER_OK) use(r.now_ns);
 *     }
 *
 * Errors follow POSIX: -1 and posix_errno(). Two layers of failure are
 * separate: a -1 here means the transport failed (EIO, EBADF, EINVAL,
 * ENOMEM); a server's refusal is a successful call whose reply status
 * is not OK.
 *
 * Capabilities in a request move to the server. Pack them at the front
 * of caps[] and fill the rest with NM_VOID_CAP; a hole is EINVAL. To
 * keep a capability, pass a reference derived from it (nomad.h,
 * nomad_cap_mint).
 *
 * Calls on one session are sequential: one in flight at a time. */
#ifndef NOMAD_SESSION_H
#define NOMAD_SESSION_H

#include <stdint.h>

#include "proto/nidl.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The handle of the loader-granted service capability minted with
 * `brand` (the server's four-byte tag, little-endian in the low bytes),
 * or 0 when this process holds none. `tranche` is the entry's arg0. */
uint64_t nomad_service_find(uint64_t tranche, uint64_t brand);

/* Connects to the server behind a doorbell sender capability. Returns a
 * session handle (>= 0), or -1: EIO the server refused, ENOMEM the
 * process's session address budget is spent. */
int64_t nomad_session_open(uint64_t service);

/* One synchronous call. data and caps point at four words each (caps
 * may be NULL for none). The reply lands in reply_data and reply_caps;
 * either may be NULL, and either may alias the request arrays.
 * Returns 0, or -1. */
int nomad_session_call(int64_t session, const uint64_t data[4], const uint64_t caps[4],
                       uint64_t reply_data[4], uint64_t reply_caps[4]);

/* One request without a reply, for operations the protocol accepts as
 * NOTIFY. Returns 0, or -1. */
int nomad_session_send(int64_t session, const uint64_t data[4], const uint64_t caps[4]);

/* Says goodbye and releases the session's ring. Returns 0, or -1 EBADF. */
int nomad_session_close(int64_t session);

/* The errno of the last libposix call. */
int posix_errno(void);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_SESSION_H */
