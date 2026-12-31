/* libnomad-c: the native C layer of the system's own programs.
 *
 * What libc keeps internal (it is ISO C only), the system programs get
 * here: the boot tranche, the session transport to a server (the
 * client half of lib/libnomad/src/session.rs), frames and mappings, a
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
#define NM_ROLE_DOORBELL 3 /* the channel a server receives on: handle = a READ reference */
#define NM_ROLE_SERVICE 8
#define NM_ROLE_DISPLAY 17
#define NM_ROLE_LOG 21 /* the kernel log ring: handle = frame, aux = pages */
#define NM_ROLE_FIRMWARE 23 /* driver package firmware file: handle = RO frame, badge = bytes, aux = name word */
#define NM_ROLE_VBIOS 22 /* display adapter video BIOS: handle = RO frame, badge = bytes, aux = pages */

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
/* A peer's frame (a reference), read-write and pinned: it stays here when
 * the peer takes it back or dies, where a plain mapping would fault. */
int64_t nm_map_peer(uint64_t frame, uint64_t va);
void nm_unmap(uint64_t va, uint64_t len);
/* Maps a frame reference read-only at va. 0 or a negative kernel code. */
int64_t nm_map_ro(uint64_t frame, uint64_t va);

/* Sleeps about `ms` milliseconds. */
void nm_sleep_ms(unsigned ms);

/* --- Waiting on many sources (wait-any) ---------------------------------
 *
 * One sleep handle collects every source a loop waits for: channels
 * bound with nm_waiter_watch (IPC_CHANNEL_NOTIFY — each delivery or
 * close ORs the source's bit into the handle's word), task deaths
 * (TASK_EXIT_BIND to w->sync), IRQs. nm_waiter_wait returns the
 * accumulated bits, or NM_WAIT_TIMEOUT once the deadline passed. A
 * woken loop drains its sources with try-receives: a bit says "look",
 * never "exactly one message". */

#define NM_WAIT_TIMEOUT (UINT64_C(1) << 63)
#define NM_WAIT_FOREVER UINT64_MAX

struct nm_waiter {
    uint64_t sync; /* the owned sleep handle */
};

/* 0, or -1 when no handle could be made. */
int nm_waiter_init(struct nm_waiter *w);
/* Wakes `w` with `bit` (nonzero, below bit 63) on every delivery into
 * the channel and on its close. `owned`: the channel cap is owned (else
 * a reference with READ). 0, or the kernel's negative code. */
int64_t nm_waiter_watch(struct nm_waiter *w, uint64_t chan, int owned, uint64_t bit);
/* The bits that woke us (NM_WAIT_TIMEOUT may be among them). `deadline`
 * is absolute (nm_deadline_ms) or NM_WAIT_FOREVER. */
uint64_t nm_waiter_wait(struct nm_waiter *w, uint64_t deadline);
/* The absolute deadline `ms` milliseconds from now. */
uint64_t nm_deadline_ms(unsigned ms);
/* Drops every plain word waiting in an owned channel (wake lanes);
 * returns how many. */
unsigned nm_drain(uint64_t chan);
/* A wake lane for a server that sends "look" words (SET_WAKE,
 * SUBSCRIBE): makes a channel, watches it with `bit` and puts the
 * send-only reference to convey into `sender`. Returns the channel to
 * nm_drain after each wake, or a negative step. */
int64_t nm_wake_lane(struct nm_waiter *w, uint64_t bit, uint64_t *sender);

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
    int broken;     /* a transport error desynchronized the ring: refuse */
    /* The kernel closed the reply lane (not a BYE): the server instance
     * is gone (IPC_CHANNEL_ORPHAN_CLOSE — it held the only sender) or its
     * door was revoked. The next call connects again through `service`
     * (srv-init keeps a restarted server's door). */
    int peer_gone;
    uint32_t generation; /* reconnects so far: server-side state did not survive them */
    uint64_t service;    /* the service sender the session was opened with */
};

/* How a request's cap travels (per slot). */
#define NM_CAP_MOVE_REF 0   /* a reference, moved (the default) */
#define NM_CAP_COPY_OWNED 1 /* an owned frame, copied: both sides keep it */
#define NM_CAP_MOVE_OWNED 2 /* an owned frame, moved */

/* Connects to the server behind `door`; the session's ring maps at
 * ring_va (two pages). 0, or -1. */
int nm_session_open(struct nm_session *s, uint64_t door, uint64_t ring_va);

/* Same as [`nm_session_open`], bounded: the whole handshake (CONNECT,
 * ACCEPT, CONNECT_REPLY) is retried only until the absolute `deadline`
 * (nm_deadline_ms), so a silent server cannot hold the caller. */
int nm_session_open_deadline(struct nm_session *s, uint64_t door, uint64_t ring_va, uint64_t deadline);

/* Disconnects and frees local resources. The caller still owns the door. */
void nm_session_close(struct nm_session *s);

/* Connects again through the service door, at the same ring address: the
 * server this session spoke to is gone. A call on a session whose server
 * died does this by itself (the call that saw the death failed: its
 * outcome is unknown). 0, or -1 (the session stays closed). */
int nm_session_reconnect(struct nm_session *s, uint64_t deadline);

/* One call: data[4] out, caps[4] (NM_VOID_CAP-padded) with their modes,
 * reply[4] back (the server's data words). 0, or -1 on a transport
 * failure. Reply caps beyond `reply_cap` (may be NULL) are dropped.
 * A send failure is rolled back when the server cannot have seen the
 * request (the slot is unpublished, the caps stay the caller's); a
 * failure the server could half-see marks the session unusable — every
 * further call on it refuses without touching the ring. */
int nm_session_call(struct nm_session *s, const uint64_t data[4], const uint64_t caps[4], const int modes[4],
                    uint64_t reply[4], uint64_t *reply_cap);

/* Same as [`nm_session_call`], bounded: the doorbell and the reply wait
 * are retried only until the absolute `deadline` (nm_deadline_ms). A
 * timeout leaves the session unusable (a late reply must not answer a
 * later call) — close it and reconnect. */
int nm_session_call_deadline(struct nm_session *s, const uint64_t data[4], const uint64_t caps[4],
                             const int modes[4], uint64_t reply[4], uint64_t *reply_cap, uint64_t deadline);

/* --- SRV.Exec, the process manager (the "psrv" door) ------------------- *
 * Every app is born with the door; include/abi/permabi/src/lib.rs has the words.
 * No libposix needed: system tools speak the protocol directly. */

#define NM_PM_BRAND NM_TAG('p', 's', 'r', 'v')
#define NM_PM_OP_KILL UINT64_C(2)
#define NM_PM_OP_SIGNAL UINT64_C(7) /* arg = pid, arg2 = signal; 0 probes, 9 kills.
                                     * v8: caps[0] = proc-cap reference signals across
                                     * brands (CAP_SAME; spent by the attempt). */
#define NM_PM_OP_LIST UINT64_C(14)
#define NM_PM_OP_INFO UINT64_C(15)
#define NM_PM_LIST_ALIVE (UINT64_C(1) << 32)
#define NM_PM_LIST_MINE (UINT64_C(1) << 33)
#define NM_PM_INFO_CPU UINT64_C(0)
#define NM_PM_INFO_NAME UINT64_C(1)

struct nm_pm {
    struct nm_session s;
    uint64_t tag;
};

/* Connects over the tranche's psrv door; the ring maps at ring_va. 0, or -1. */
int nm_pm_open(struct nm_pm *pm, uint64_t ring_va);
void nm_pm_close(struct nm_pm *pm);
/* One request; the reply's two words in out[2]. Returns the PM status
 * (0 = PM_OK), or -1 on a transport failure. */
int64_t nm_pm_call(struct nm_pm *pm, uint64_t op, uint64_t arg, uint64_t arg2, uint64_t out[2]);
/* The same with four conveyed caps (NM_VOID_CAP: none), moved with the
 * call; the reply's cap lands in *reply_cap (NM_VOID_CAP: none). */
int64_t nm_pm_call_caps(struct nm_pm *pm, uint64_t op, uint64_t arg, uint64_t arg2, const uint64_t caps[4],
                        uint64_t out[2], uint64_t *reply_cap);

#define NM_PM_OP_LAUNCH UINT64_C(1)
#define NM_PM_OP_ARGV UINT64_C(4)
#define NM_PM_OP_WAIT UINT64_C(6)
#define NM_PM_OP_LAUNCH_TERMINAL UINT64_C(12)
#define NM_PM_OP_LAUNCH_PAD UINT64_C(13)
#define NM_PM_OP_NARROW UINT64_C(16) /* arg = services withheld from the next launch */
#define NM_PM_OP_ARGV_RESET UINT64_C(39) /* forget the pending launch of this caller */
#define NM_PM_OP_LAUNCH_DESKTOP UINT64_C(40) /* a user's desktop: with the screen and the seat */
#define NM_PM_E_ARGS 11
#define NM_PM_WAIT_NOHANG UINT64_C(1)
#define NM_PM_WAIT_PARK UINT64_C(2)
/* v10 (include/abi/permabi): job control. LAUNCH_ATTR sets a word of the next
 * launch (PGROUP 0: the child leads a group of its own); SIGNAL with
 * SIGNAL_GROUP names a group; WAIT with WAIT_STOPPED also answers a
 * child stopped since it was last reported (word STATE_STOPPED|sig). */
#define NM_PM_OP_LAUNCH_ATTR UINT64_C(17)
#define NM_PM_ATTR_PGROUP UINT64_C(2)
#define NM_PM_SIGNAL_GROUP (UINT64_C(1) << 8)
#define NM_PM_WAIT_STOPPED UINT64_C(16)
#define NM_PM_STATE_STOPPED (UINT64_C(1) << 59)
#define NM_PM_STATE_CONTINUED (UINT64_C(1) << 58)
/* v11 (include/abi/permabi, include/proto/pipe.nidl): pipes srv-exec owns. CREATE
 * answers (id, the frame's cap); PASS names an end the next launch hands
 * on (its fd row: plane NM_PM_PLANE_PIPE, handle id << 2 | end); CLOSE
 * gives ends up. */
#define NM_PM_OP_PIPE_CREATE UINT64_C(23)
#define NM_PM_OP_PIPE_CAPS UINT64_C(24)
#define NM_PM_OP_PIPE_CLOSE UINT64_C(25)
#define NM_PM_OP_PIPE_PASS UINT64_C(26)
#define NM_PM_PIPE_READ UINT64_C(1)
#define NM_PM_PIPE_WRITE UINT64_C(2)
#define NM_PM_PLANE_PIPE 5

/* --- srv-input seat0 ---------------------------------------------------- */

struct nm_input_event;

struct nm_seat {
    struct nm_session owner;
    uint64_t ring;     /* the client event ring's frame (owned), 0 when none */
    uint64_t ring_va;  /* the client event ring (order 4) */
    uint64_t capacity;
    uint64_t wake;     /* the wake lane's receiver (owned), 0 when none */
};

/* Takes seat0: SEAT_ASSIGN through the admin door (moving one owner
 * cap), then OPEN_SEAT through the other owner door with a fresh ring
 * mapped at ring_va. The temporary admin session closes on every
 * path; a failed subscription frees its own ring and session, so a
 * retry works on the same addresses. 0, or the failing step's
 * negative number. */
int nm_seat_open(struct nm_seat *seat, uint64_t admin_door, uint64_t owner_assign, uint64_t owner_door,
                 uint64_t session_va, uint64_t ring_va);

/* SEAT_ASSIGN alone: the seat goes to the holder of `owner`'s badge (the
 * capability is spent), through a session that lives for this call. */
int nm_seat_assign(uint64_t admin_door, uint64_t owner, uint64_t session_va);

/* Subscribes without reassigning the seat (e.g. the SAS holder). */
int nm_seat_subscribe(struct nm_seat *seat, uint64_t door, uint64_t session_va, uint64_t ring_va);

/* Ends a subscription; the addresses may be used again. */
void nm_seat_close(struct nm_seat *seat);

/* Asks srv-input to kick a fresh wake lane after each batch of records
 * (SET_WAKE) and binds the lane to `w` under `bit`: the loop sleeps in
 * nm_waiter_wait instead of polling the ring. 0, or a negative step. */
int nm_seat_wake(struct nm_seat *seat, struct nm_waiter *w, uint64_t bit);

/* Whether srv-input still knows the subscription. One that was started
 * again knows nobody, and nothing says so: a program that lives by its keys
 * asks every few seconds. 0: close it, assign the seat again if that was
 * this program's doing, and subscribe. */
int nm_seat_alive(struct nm_seat *seat);

/* Takes up to `max` events from the ring; returns how many (drains the
 * wake lane first, so a later batch wakes again). */
size_t nm_seat_poll(struct nm_seat *seat, struct nm_input_event *out, size_t max);

/* --- srv-auth ------------------------------------------------------------ */

/* The words of include/abi/authabi a C program uses. */
#define NM_AUTH_OP_LOGOFF 3
#define NM_AUTH_OP_WHOAMI 4
#define NM_AUTH_OP_USER_RIGHTS 6
#define NM_AUTH_OP_SESSION_LIVE 7
#define NM_AUTH_E_NO_SESSION 5
#define NM_AUTH_E_MUST_CHANGE 8

#define NM_AUTH_NAME_MAX 15
#define NM_AUTH_CRED_MAX 64

/* LOGON: the name inline, the password in a fresh frame (wiped from
 * our side before it moves). Returns the auth status (0 = ok) or -1 on a
 * transport failure; *session gets the session id. */
int64_t nm_auth_logon(struct nm_session *auth, const char *name, const char *pass, size_t pass_len,
                      uint64_t scratch_va, uint64_t *session);

/* Same as nm_auth_logon, and also returns the user's FS session cap
 * (from reply caps[0], or NM_VOID_CAP if srv-auth had no FS road). */
int64_t nm_auth_logon_fs(struct nm_session *auth, const char *name, const char *pass, size_t pass_len,
                         uint64_t scratch_va, uint64_t *session, uint64_t *fs_cap);

/* --- SRV.Auth's user plane (include/proto/users.nidl) -------------------------- *
 * Apps whose manifest grants service "auth" are born with SRV.Auth's
 * door under their own brand ("au" << 48 | pid). */

/* Connects over the tranche's auth door. 0, or -1. */
int nm_users_open(struct nm_session *s, uint64_t ring_va);

/* One user-plane call: data = {op, tag, a, b}; `frame` (len bytes, may be
 * NULL) rides a fresh page that the server may fill: its content comes
 * back into `frame` (the page is wiped either way). Returns the status,
 * or -1 on a transport failure; out[0..1] = the reply's r0, r1. */
int64_t nm_users_call(struct nm_session *s, uint64_t op, uint64_t a, uint64_t b, void *frame, size_t len,
                      uint64_t scratch_va, uint64_t out[2]);

/* --- The file server's media words (include/proto/fs.nidl) --------------------- *
 * Apps whose manifest grants service "media" are born with the file
 * server's door under their own badge ("fm" << 48 | pid). It carries the
 * volume listing, FSCK and FORMAT only (the last two on an unmounted
 * volume); it is not a file session. */

/* Connects over the tranche's media door. 0, or -1. */
int nm_media_open(struct nm_session *s, uint64_t ring_va);

/* One media call, shaped like nm_users_call (the status is the FS word;
 * -1 on a transport failure). `a` is the media id (the cursor for
 * MEDIA_LIST), `b` the op's offset word. */
int64_t nm_media_call(struct nm_session *s, uint64_t op, uint64_t a, uint64_t b, void *frame, size_t len,
                      uint64_t scratch_va, uint64_t out[2]);

/* --- SRV.Dev's catalog, read-only (include/abi/devabi/src/lib.rs) -------------- *
 * Apps whose manifest grants service "devices" are born with SRV.Dev's
 * door under their own viewer badge ("dv" << 48 | pid). It answers ENUM,
 * DESCRIBE, EVENTS and TREE; every acting word (claim, release, load)
 * refuses. */

#define NM_DEV_OP_TREE UINT64_C(11)
#define NM_DEV_OK UINT64_C(0)
#define NM_DEV_E_REFUSED UINT64_C(7)
#define NM_DEV_E_NO_MEMORY UINT64_C(8)
#define NM_DEV_TREE_MAGIC NM_TAG('M', 'Z', 'D', 'T')
#define NM_DEV_TREE_VERSION UINT64_C(1)
#define NM_DEV_TREE_ROOT UINT64_MAX
#define NM_DEV_PROVIDER_BIT (UINT64_C(1) << 32)
#define NM_DEV_NAME_LEN 16
#define NM_DEV_STATE_PRESENT 0
#define NM_DEV_STATE_RUNNING 1
#define NM_DEV_STATE_DEAD 2
#define NM_DEV_SOURCE_PCI 0
#define NM_DEV_SOURCE_PLATFORM 1
#define NM_DEV_SOURCE_VIRTUAL 2
#define NM_DEV_CLASS_STREAM 1
#define NM_DEV_CLASS_BLOCK 2
#define NM_DEV_CLASS_NET 3
#define NM_DEV_CLASS_RTC 4
#define NM_DEV_CLASS_POWER 5
#define NM_DEV_CLASS_INPUT 6
#define NM_DEV_CLASS_DISPLAY 7

struct nm_dev_tree_header {
    uint64_t magic, version, count, total;
};

/* One node (80 bytes; devabi's DevTreeRecord). */
struct nm_dev_tree_record {
    uint64_t id;          /* ECAM id, platform id, or provider id */
    uint64_t parent;      /* a bridge's ECAM id, or NM_DEV_TREE_ROOT */
    uint64_t driver_task; /* 0: none running */
    uint32_t class_code;  /* PCI class triple (0 off PCI) */
    uint32_t serving_class;
    uint16_t vendor, device, iface_version;
    uint8_t state, source, secondary_bus, header_type;
    uint8_t reserved[6];
    char driver[NM_DEV_NAME_LEN]; /* NUL-padded */
    char name[NM_DEV_NAME_LEN];   /* NUL-padded */
};

/* Connects over the tranche's viewer door. 0, or -1. */
int nm_dev_open(struct nm_session *s, uint64_t ring_va);

/* TREE: maps the answer page read-only at page_va (one page; unmap with
 * nm_unmap(page_va, 4096)). Returns the status (NM_DEV_OK with *count
 * records, *total in the catalog; an empty catalog maps nothing), or -1
 * on a transport failure. */
int64_t nm_dev_tree(struct nm_session *s, uint64_t page_va, const struct nm_dev_tree_header **head,
                    const struct nm_dev_tree_record **records);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_NM_H */
