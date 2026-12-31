/* libnomad-c: see <nomad/nm.h>. The transport mirrors
 * lib/libnomad/src/session.rs (client half) and libc's fs.cpp; the wire
 * numbers come from <nomad/ring.h>. */
#include <nomad/nm.h>

#include <nomad.h>
#include <nomad/proto/input.h>
#include <nomad/ring.h>
#include <string.h>

extern uint64_t __nomad_tranche; /* crt1 */

#define PAGE 4096u
#define TRANCHE_MAGIC UINT64_C(0x00314E4152545A4D)
#define TRANCHE_MAX ((PAGE - 16) / 32)

static bool failed(int64_t r) { return r < 0; }

const struct nm_entry *nm_tranche_find(uint64_t role, uint64_t badge, unsigned nth) {
    uint64_t va = __nomad_tranche;
    if (va == 0 || (va & (PAGE - 1)) != 0)
        return nullptr;
    const uint64_t *w = (const uint64_t *)(uintptr_t)va;
    if (w[0] != TRANCHE_MAGIC || w[1] > TRANCHE_MAX)
        return nullptr;
    const struct nm_entry *e = (const struct nm_entry *)(w + 2);
    for (uint64_t i = 0; i < w[1]; i++) {
        if (e[i].kind != role || (badge != 0 && e[i].badge != badge))
            continue;
        if (nth-- == 0)
            return &e[i];
    }
    return nullptr;
}

static uint64_t handle_of(uint64_t role) {
    const struct nm_entry *e = nm_tranche_find(role, 0, 0);
    return e ? e->handle : 0;
}

int64_t nm_frame_alloc(unsigned order) {
    return nomad_syscall3(NOMAD_SYS_MEM_ALLOC, handle_of(NM_ROLE_POOL), NOMAD_CAP_REF, order);
}

int64_t nm_map(uint64_t frame, int owned, uint64_t va, unsigned cache) {
    return nomad_mem_map_cache(frame, owned ? NOMAD_CAP_OWNED : NOMAD_CAP_REF, handle_of(NM_ROLE_SELF_AS),
                               NOMAD_CAP_REF, va, NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE, cache);
}

int64_t nm_map_peer(uint64_t frame, uint64_t va) {
    return nomad_syscall6(NOMAD_SYS_MEM_MAP, frame, (uint64_t)NOMAD_CAP_REF, handle_of(NM_ROLE_SELF_AS),
                          (uint64_t)NOMAD_CAP_REF, va,
                          (uint64_t)(NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE) | NOMAD_MAP_PIN);
}
int64_t nm_map_ro(uint64_t frame, uint64_t va) {
    return nomad_mem_map_cache(frame, NOMAD_CAP_REF, handle_of(NM_ROLE_SELF_AS), NOMAD_CAP_REF, va,
                               NOMAD_RIGHT_READ, NOMAD_MAP_CACHE_DEFAULT);
}

void nm_unmap(uint64_t va, uint64_t len) {
    (void)nomad_syscall4(NOMAD_SYS_MEM_UNMAP, handle_of(NM_ROLE_SELF_AS), NOMAD_CAP_REF, va, len);
}

void nm_sleep_ms(unsigned ms) {
    static int64_t sync = -1;
    static uint64_t word;
    if (sync < 0)
        sync = nomad_sleep_handle_create();
    uint64_t freq = (uint64_t)nomad_time_freq();
    uint64_t deadline = (uint64_t)nomad_time_now() + freq / 1000 * ms;
    if (sync < 0) {
        while ((uint64_t)nomad_time_now() < deadline)
            nomad_syscall0(NOMAD_SYS_TASK_YIELD);
        return;
    }
    (void)nomad_futex_wait((uint64_t)(uintptr_t)&word, 0, (uint64_t)sync, NOMAD_CAP_OWNED, deadline);
}

int nm_waiter_init(struct nm_waiter *w) {
    int64_t h = nomad_sleep_handle_create();
    if (h < 0)
        return -1;
    w->sync = (uint64_t)h;
    return 0;
}

int64_t nm_waiter_watch(struct nm_waiter *w, uint64_t chan, int owned, uint64_t bit) {
    return nomad_ipc_channel_notify(chan, owned ? NOMAD_CAP_OWNED : NOMAD_CAP_REF, w->sync, NOMAD_CAP_OWNED, bit);
}

uint64_t nm_deadline_ms(unsigned ms) {
    uint64_t freq = (uint64_t)nomad_time_freq();
    return (uint64_t)nomad_time_now() + freq / 1000 * ms;
}

uint64_t nm_waiter_wait(struct nm_waiter *w, uint64_t deadline) {
    int64_t word = nomad_sleep_wait_until(w->sync, NOMAD_CAP_OWNED, deadline);
    /* A refusal (no timer for a finite deadline) reads as a timeout:
     * the loop re-checks its sources, never spins on an error. */
    return word < 0 ? NM_WAIT_TIMEOUT : (uint64_t)word;
}

unsigned nm_drain(uint64_t chan) {
    unsigned n = 0;
    uint64_t badge;
    while (nomad_ipc_try_recv(chan, NOMAD_CAP_OWNED, &badge) >= 0 && n < 4096)
        n++;
    return n;
}

int64_t nm_wake_lane(struct nm_waiter *w, uint64_t bit, uint64_t *sender) {
    int64_t lane = nomad_ipc_channel_create(2);
    if (lane < 0)
        return -1;
    int64_t ref = nomad_cap_mint((uint64_t)lane, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    if (ref < 0 || nm_waiter_watch(w, (uint64_t)lane, 1, bit) < 0) {
        /* The minted reference first: a channel with references stays. */
        (void)nomad_cap_revoke((uint64_t)lane);
        (void)nomad_cap_destroy_owned((uint64_t)lane);
        return -2;
    }
    *sender = (uint64_t)ref;
    return lane;
}

void nm_log(const char *line) {
    char buf[32];
    size_t n = strlen(line);
    while (n > 0) {
        size_t k = n < 31 ? n : 31;
        memcpy(buf, line, k);
        buf[k] = 0;
        nomad_log(buf);
        line += k;
        n -= k;
    }
}

/* --- Sessions ---------------------------------------------------------- */

/* The reply lane's cap buffer: [0] the count, [1..=4] the handles. */
#define RECV_CAPS 5

/* A non-blocking receive with a cap buffer: the word, or the kernel's
 * negative code (IPC_WOULD_BLOCK when the lane is empty). */
static int64_t chan_try_recv(uint64_t chan, uint64_t capbuf[RECV_CAPS]) {
    capbuf[0] = 0;
    return nomad_syscall4(NOMAD_SYS_IPC_TRY_RECV, chan, (uint64_t)NOMAD_CAP_OWNED,
                          (uint64_t)(uintptr_t)capbuf, RECV_CAPS);
}

/* One receive from a lane: FOREVER parks in the kernel; a deadline
 * bounds the wait - the lane is watched, so a delivery (or its close)
 * wakes the sleeper, and the expiry ends the attempt. */
static int64_t chan_recv(uint64_t chan, uint64_t capbuf[RECV_CAPS], uint64_t deadline) {
    if (deadline == NM_WAIT_FOREVER) {
        uint64_t badge;
        capbuf[0] = 0;
        return nomad_ipc_recv_buf(chan, NOMAD_CAP_OWNED, (uint64_t)(uintptr_t)capbuf, RECV_CAPS, &badge);
    }
    int64_t word = chan_try_recv(chan, capbuf);
    if (word >= 0)
        return word;
    int64_t handle = nomad_sleep_handle_create();
    if (handle < 0)
        return -1;
    while (word == -(int64_t)NOMAD_E_IPC_WOULD_BLOCK) {
        int64_t now = nomad_time_now();
        if (now < 0 || (uint64_t)now >= deadline)
            break;
        if (nomad_ipc_channel_notify(chan, NOMAD_CAP_OWNED, (uint64_t)handle, NOMAD_CAP_OWNED, 1) < 0)
            break; /* the lane died */
        word = chan_try_recv(chan, capbuf); /* a racing delivery, after the arming */
        if (word >= 0 || word != -(int64_t)NOMAD_E_IPC_WOULD_BLOCK)
            break;
        (void)nomad_sleep_wait_until((uint64_t)handle, NOMAD_CAP_OWNED, deadline);
        word = chan_try_recv(chan, capbuf);
    }
    nomad_cap_destroy_owned((uint64_t)handle);
    return word;
}

/* One doorbell word: FOREVER parks in the kernel; a deadline bounds
 * the retries on a full lane (a full lane is the server's to drain -
 * 50 ms naps until the budget ends). `mode` < 0 sends a plain word,
 * else the cap travels as the mode says; an undelivered cap stays the
 * caller's (the kernel's attempt is atomic). */
static int64_t door_send(uint64_t door, uint64_t word, uint64_t cap, int mode, uint64_t deadline) {
    int64_t r;
    if (deadline == NM_WAIT_FOREVER) {
        if (mode < 0)
            return nomad_ipc_send(door, NOMAD_CAP_REF, word);
        if (mode == NM_CAP_COPY_OWNED)
            return nomad_ipc_send_cap(door, NOMAD_CAP_REF, word, cap, NOMAD_CAP_OWNED, 1);
        if (mode == NM_CAP_MOVE_OWNED)
            return nomad_ipc_send_cap(door, NOMAD_CAP_REF, word, cap, NOMAD_CAP_OWNED, 0);
        return nomad_ipc_send_cap(door, NOMAD_CAP_REF, word, cap, NOMAD_CAP_REF, 0);
    }
    int64_t handle = -1, freq = nomad_time_freq();
    for (;;) {
        if (mode < 0)
            r = nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, door, (uint64_t)NOMAD_CAP_REF, word, 0, 0, 0);
        else if (mode == NM_CAP_COPY_OWNED)
            r = nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, door, (uint64_t)NOMAD_CAP_REF, word, cap,
                               (uint64_t)NOMAD_CAP_OWNED, NOMAD_IPC_CAP_COPY);
        else if (mode == NM_CAP_MOVE_OWNED)
            r = nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, door, (uint64_t)NOMAD_CAP_REF, word, cap,
                               (uint64_t)NOMAD_CAP_OWNED, 0);
        else
            r = nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, door, (uint64_t)NOMAD_CAP_REF, word, cap,
                               (uint64_t)NOMAD_CAP_REF, 0);
        if (r >= 0 || r != -(int64_t)NOMAD_E_IPC_WOULD_BLOCK)
            break; /* delivered, or a final refusal (the lane died) */
        int64_t now = nomad_time_now();
        if (now < 0 || freq <= 0 || (uint64_t)now >= deadline)
            break; /* out of budget: not delivered */
        if (handle < 0) {
            handle = nomad_sleep_handle_create();
            if (handle < 0)
                return -1;
        }
        uint64_t until = (uint64_t)now + (uint64_t)freq / 20;
        if (until > deadline)
            until = deadline;
        (void)nomad_sleep_wait_until((uint64_t)handle, NOMAD_CAP_OWNED, until);
    }
    if (handle >= 0)
        nomad_cap_destroy_owned((uint64_t)handle);
    return r;
}

int nm_session_open(struct nm_session *s, uint64_t door, uint64_t ring_va) {
    return nm_session_open_deadline(s, door, ring_va, NM_WAIT_FOREVER);
}

int nm_session_open_deadline(struct nm_session *s, uint64_t door, uint64_t ring_va, uint64_t deadline) {
    *s = (struct nm_session){0};
    if (door == 0)
        return -1;
    int64_t ring = nm_frame_alloc(NM_RING_ORDER);
    if (failed(ring))
        return -1;
    if (failed(nm_map((uint64_t)ring, 1, ring_va, NOMAD_MAP_CACHE_DEFAULT))) {
        nomad_cap_destroy_owned((uint64_t)ring);
        return -1;
    }
    struct nm_ring_header *h = (struct nm_ring_header *)(uintptr_t)ring_va;
    h->magic = NM_RING_MAGIC;
    h->slots = NM_RING_SLOTS;
    h->slot_bytes = NM_RING_SLOT_BYTES;
    __atomic_store_n(&h->head, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&h->tail, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&h->publish_lock, 0, __ATOMIC_RELEASE);

    int64_t reply = nomad_ipc_channel_create(16);
    /* The server holds the only sender into the reply lane: when it dies
     * the kernel closes the lane, and a call waiting for its answer wakes
     * instead of waiting for good (an older kernel refuses the word). */
    if (!failed(reply))
        (void)nomad_ipc_channel_orphan_close((uint64_t)reply);
    int64_t sender = failed(reply) ? reply
                                   : nomad_cap_mint((uint64_t)reply, NOMAD_CAP_OWNED,
                                                    NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    /* CONNECT on the service door: the reply sender (moved). The
     * server answers ACCEPT on that lane with the connection's own
     * sender; the ring (a copy: the server maps it, it stays ours)
     * then rides CONNECT_REPLY on that sender. */
    if (!failed(sender)) {
        if (!failed(door_send(door, nm_doorbell(NM_DOOR_CONNECT, 1, 0, 0), (uint64_t)sender,
                              NM_CAP_MOVE_REF, deadline))) {
            uint64_t capbuf[RECV_CAPS], word;
            do {
                word = chan_recv((uint64_t)reply, capbuf, deadline);
            } while (!failed(word) && nm_doorbell_kind((uint64_t)word) == NM_DOOR_PROBE);
            if (!failed(word) && nm_doorbell_kind((uint64_t)word) == NM_DOOR_ACCEPT &&
                ((uint64_t)word & 0xFFFFFFFFu) == 0) {
                int own = nm_doorbell_caps((uint64_t)word) >= 1 && capbuf[0] >= 1;
                uint64_t conn = own ? capbuf[1] : door;
                if (!failed(door_send(conn, nm_doorbell(NM_DOOR_CONNECT_REPLY, 1, 0, NM_RING_PAGES),
                                      (uint64_t)ring, NM_CAP_COPY_OWNED, deadline))) {
                    *s = (struct nm_session){.door = conn, .own_door = own, .reply = (uint64_t)reply,
                                             .ring = (uint64_t)ring, .ring_va = ring_va, .service = door};
                    return 0;
                }
                (void)nomad_ipc_send(conn, NOMAD_CAP_REF, nm_doorbell(NM_DOOR_BYE, 0, 0, 0));
                if (own)
                    nomad_cap_destroy(conn);
            }
        } else {
            nomad_cap_destroy((uint64_t)sender);
        }
    }
    nm_unmap(ring_va, NM_RING_PAGES * PAGE);
    if (!failed(reply))
        (void)nomad_cap_revoke((uint64_t)reply); /* the server may hold them */
    (void)nomad_cap_revoke((uint64_t)ring);
    return -1;
}

/* The session's local resources: its own sender, the reply lane, the
 * ring's mapping and frame. */
static void session_release(struct nm_session *s) {
    if (s->own_door)
        nomad_cap_destroy(s->door);
    /* Revoked, not destroyed: the server lets its references go only when
     * it reads the BYE, and a destroy before that is refused — the object
     * then stayed for good. Its mapping of the ring is pinned. */
    (void)nomad_cap_revoke(s->reply);
    nm_unmap(s->ring_va, NM_RING_PAGES * PAGE);
    (void)nomad_cap_revoke(s->ring);
}

void nm_session_close(struct nm_session *s) {
    if (!s->door) {
        *s = (struct nm_session){0};
        return;
    }
    if (!s->peer_gone)
        (void)nomad_ipc_send(s->door, NOMAD_CAP_REF, nm_doorbell(NM_DOOR_BYE, 0, 0, 0));
    session_release(s);
    *s = (struct nm_session){0};
}

int nm_session_reconnect(struct nm_session *s, uint64_t deadline) {
    uint64_t service = s->service, ring_va = s->ring_va;
    uint32_t generation = s->generation;
    if (service == 0 || ring_va == 0)
        return -1;
    if (s->door) /* not yet released (a failed reconnect already did) */
        session_release(s);
    if (nm_session_open_deadline(s, service, ring_va, deadline) != 0) {
        /* Nothing held; the next call tries again. */
        *s = (struct nm_session){.broken = 1, .peer_gone = 1, .generation = generation,
                                 .service = service, .ring_va = ring_va};
        return -1;
    }
    s->generation = generation + 1;
    return 0;
}

/* Rolls the slot a failed doorbell left published back off the ring.
 * The session has one call in flight and the send failed, so the
 * server never saw the request: with the server's consumption and
 * our publication still where we left them (head == tail == our slot),
 * un-publishing restores the ring for the next call. A ring that
 * disagrees retires the session instead: its slot-to-doorbell pairing
 * can no longer be trusted, and a later call would answer with one
 * request's slot and another's caps. */
static void rollback_publication(struct nm_session *s, uint64_t tail) {
    struct nm_ring_header *h = (struct nm_ring_header *)(uintptr_t)s->ring_va;
    uint64_t expected = 0;
    if (!__atomic_compare_exchange_n(&h->publish_lock, &expected, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        s->broken = 1;
        return;
    }
    uint64_t head = __atomic_load_n(&h->head, __ATOMIC_RELAXED);
    uint64_t now = __atomic_load_n(&h->tail, __ATOMIC_RELAXED);
    if (head == tail && now == tail + 1) {
        __atomic_store_n(&h->tail, tail, __ATOMIC_RELEASE);
        __atomic_store_n(&h->publish_lock, 0, __ATOMIC_RELEASE);
        return;
    }
    __atomic_store_n(&h->publish_lock, 0, __ATOMIC_RELEASE);
    s->broken = 1;
}

/* A doorbell send failed before the server could see anything: the
 * slot goes back (or the session retires), the sequence number with
 * it, and the caller keeps its caps — the kernel returns a cap an
 * attempt could not deliver (a full lane's timeout included: the
 * word never left). */
static int send_failed(struct nm_session *s, uint64_t tail, uint64_t seq) {
    rollback_publication(s, tail);
    if (!s->broken)
        s->seq = seq;
    return -1;
}

int nm_session_call(struct nm_session *s, const uint64_t data[4], const uint64_t caps[4], const int modes[4],
                    uint64_t reply[4], uint64_t *reply_cap) {
    return nm_session_call_deadline(s, data, caps, modes, reply, reply_cap, NM_WAIT_FOREVER);
}

int nm_session_call_deadline(struct nm_session *s, const uint64_t data[4], const uint64_t caps[4],
                             const int modes[4], uint64_t reply[4], uint64_t *reply_cap, uint64_t deadline) {
    if (reply_cap)
        *reply_cap = NM_VOID_CAP;
    if (s->broken && s->peer_gone && nm_session_reconnect(s, deadline) != 0)
        return -1;
    if (s->broken)
        return -1;
    struct nm_ring_header *h = (struct nm_ring_header *)(uintptr_t)s->ring_va;
    uint64_t expected = 0;
    if (!__atomic_compare_exchange_n(&h->publish_lock, &expected, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return -1;
    uint64_t tail = __atomic_load_n(&h->tail, __ATOMIC_RELAXED);
    if (tail - __atomic_load_n(&h->head, __ATOMIC_ACQUIRE) >= NM_RING_SLOTS) {
        __atomic_store_n(&h->publish_lock, 0, __ATOMIC_RELEASE);
        return -1;
    }
    uint64_t seq = s->seq;
    uint64_t *slot =
        (uint64_t *)(uintptr_t)(s->ring_va + NM_RING_HEADER_BYTES + (tail & (NM_RING_SLOTS - 1)) * NM_RING_SLOT_BYTES);
    slot[0] = seq & 0xFFFFFFFFu; /* flags 0: a reply is wanted */
    slot[1] = NM_DOOR_REQ;
    /* The registers: r0 = 0, r1..r4 = the data words (the server's
     * handler reads them there), the rest zero. */
    slot[2] = 0;
    for (int i = 0; i < 4; i++)
        slot[3 + i] = data[i];
    for (int i = 4; i < 9; i++)
        slot[3 + i] = 0;
    for (int i = 0; i < 4; i++)
        slot[12 + i] = NM_VOID_CAP;
    __atomic_store_n(&h->tail, tail + 1, __ATOMIC_RELEASE);
    __atomic_store_n(&h->publish_lock, 0, __ATOMIC_RELEASE);
    s->seq = (seq + 1) & 0xFFFF;

    uint64_t k = 0;
    while (k < 4 && caps && caps[k] != NM_VOID_CAP)
        k++;
    uint64_t aux = tail & 0xFFFFFFFFu;
    if (k == 0) {
        if (failed(door_send(s->door, nm_doorbell(NM_DOOR_REQ, 0, seq, aux), 0, -1, deadline)))
            return send_failed(s, tail, seq);
    } else {
        if (failed(door_send(s->door, nm_doorbell(NM_DOOR_REQ, k, seq, aux), caps[0],
                             modes ? modes[0] : 0, deadline)))
            return send_failed(s, tail, seq);
        for (uint64_t i = 1; i < k; i++)
            if (failed(door_send(s->door, nm_doorbell(NM_DOOR_TRAIN, 1, seq, aux), caps[i],
                                 modes ? modes[i] : 0, deadline))) {
                /* The REQ word (with the first cap) is already with the
                 * server: it pairs our slot with a train that will
                 * never complete, and the next call's words would be
                 * collected as the missing cars. The session is out of
                 * use; the caps not yet sent stay the caller's. */
                s->broken = 1;
                return -1;
            }
    }

    uint64_t capbuf[RECV_CAPS] = {0};
    int64_t word;
    do { /* the server's liveness probes are dropped */
        word = chan_recv(s->reply, capbuf, deadline);
    } while (!failed(word) && nm_doorbell_kind((uint64_t)word) == NM_DOOR_PROBE);
    if (failed(word) || nm_doorbell_kind((uint64_t)word) != NM_DOOR_DONE) {
        /* The reply lane died, spoke another word, or the budget ran
         * out: the server's side of the protocol can no longer be
         * paired with ours (a late DONE must not answer the next
         * call). A lane the kernel closed means the server is gone:
         * the next call connects again. */
        s->broken = 1;
        if (word == -(int64_t)NOMAD_E_IPC_CLOSED)
            s->peer_gone = 1;
        return -1;
    }
    /* One cap a word: the first rode DONE itself, every other one has a
     * TRAIN word of its own. A cap whose object died on the way leaves its
     * word without one (a launch whose program has already ended): the
     * word still counts, and no other comes for it. */
    uint64_t announced = nm_doorbell_caps((uint64_t)word);
    if (announced >= 1 && capbuf[0] >= 1) {
        if (reply_cap)
            *reply_cap = capbuf[1];
        else
            nomad_cap_destroy(capbuf[1]);
    }
    for (uint64_t i = 1; i < announced; i++) {
        capbuf[0] = 0;
        word = chan_recv(s->reply, capbuf, deadline);
        if (failed(word) || nm_doorbell_kind((uint64_t)word) != NM_DOOR_TRAIN) {
            /* The rest of the train may still come and would answer the
             * next call; a failed call hands out no cap. */
            s->broken = 1;
            if (reply_cap && *reply_cap != NM_VOID_CAP) {
                nomad_cap_destroy(*reply_cap);
                *reply_cap = NM_VOID_CAP;
            }
            return -1;
        }
        if (capbuf[0] >= 1)
            nomad_cap_destroy(capbuf[1]);
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    /* The reply: r0 the status word, r1..r4 the data words. */
    for (int i = 0; i < 4; i++)
        reply[i] = slot[3 + i];
    return 0;
}

/* --- srv-input seat0 ---------------------------------------------------- */

#define EVENT_MAGIC UINT64_C(0x3130304752444D4E) /* "NMDRG001" */
#define EVENT_DATA 4096u
#define EVENT_CTL 64u

int nm_seat_assign(uint64_t admin_door, uint64_t owner, uint64_t session_va) {
    struct nm_session admin;
    if (nm_session_open(&admin, admin_door, session_va) != 0) {
        (void)nomad_cap_destroy(owner);
        return -1;
    }
    uint64_t data[4], caps[4], reply[4];
    struct nm_input_seat_assign_request assign = {.tag = 1, .seat = NM_INPUT_SEAT0, .owner = owner};
    nm_input_seat_assign_request_encode(&assign, data, caps);
    int rc = -2;
    if (nm_session_call(&admin, data, caps, nullptr, reply, nullptr) == 0)
        rc = reply[1] == NM_INPUT_OK ? 0 : -3;
    nm_session_close(&admin);
    return rc;
}

int nm_seat_open(struct nm_seat *seat, uint64_t admin_door, uint64_t owner_assign, uint64_t owner_door,
                 uint64_t session_va, uint64_t ring_va) {
    *seat = (struct nm_seat){0};
    int rc = nm_seat_assign(admin_door, owner_assign, session_va);
    /* A failed subscription has already freed its own ring and session; a
     * retry on the same addresses starts clean. */
    return rc != 0 ? rc : nm_seat_subscribe(seat, owner_door, session_va + 2 * PAGE, ring_va);
}

/* Rolls a half-built (or fully built) seat back: the wake lane, the
 * owner session, the event ring's mapping and frame. The seat ends
 * zeroed, so a retry works on the same addresses. */
void nm_seat_close(struct nm_seat *seat) {
    if (seat->wake)
        (void)nomad_cap_destroy_owned(seat->wake);
    nm_session_close(&seat->owner);
    if (seat->ring_va)
        nm_unmap(seat->ring_va, UINT64_C(1) << NM_INPUT_CLIENT_RING_ORDER << 12);
    if (seat->ring)
        nomad_cap_destroy_owned(seat->ring);
    *seat = (struct nm_seat){0};
}

int nm_seat_subscribe(struct nm_seat *seat, uint64_t door, uint64_t session_va, uint64_t ring_va) {
    *seat = (struct nm_seat){0};
    if (nm_session_open(&seat->owner, door, session_va) != 0)
        return -4;
    unsigned order = NM_INPUT_CLIENT_RING_ORDER;
    int64_t ring = nm_frame_alloc(order);
    if (failed(ring)) {
        nm_seat_close(seat);
        return -5;
    }
    seat->ring = (uint64_t)ring;
    if (failed(nm_map((uint64_t)ring, 1, ring_va, NOMAD_MAP_CACHE_DEFAULT))) {
        nm_seat_close(seat);
        return -6;
    }
    seat->ring_va = ring_va;
    uint64_t data[4], caps[4], reply[4];
    struct nm_input_open_seat_request open = {.tag = 2, .seat = NM_INPUT_SEAT0, .ring = (uint64_t)ring};
    nm_input_open_seat_request_encode(&open, data, caps);
    const int modes[4] = {NM_CAP_COPY_OWNED, 0, 0, 0};
    if (nm_session_call(&seat->owner, data, caps, modes, reply, nullptr) != 0) {
        nm_seat_close(seat);
        return -7;
    }
    if (reply[1] != NM_INPUT_OK) {
        nm_seat_close(seat);
        return -8;
    }
    const volatile uint64_t *hdr = (const volatile uint64_t *)(uintptr_t)ring_va;
    if (hdr[0] != EVENT_MAGIC) {
        nm_seat_close(seat);
        return -9;
    }
    seat->capacity = hdr[2];
    return 0;
}

int nm_seat_wake(struct nm_seat *seat, struct nm_waiter *w, uint64_t bit) {
    if (seat->capacity == 0)
        return -1;
    uint64_t sender;
    int64_t lane = nm_wake_lane(w, bit, &sender);
    if (lane < 0)
        return -2;
    uint64_t data[4], caps[4], reply[4];
    struct nm_input_set_wake_request req = {.tag = 3, .wake = sender};
    nm_input_set_wake_request_encode(&req, data, caps);
    if (nm_session_call(&seat->owner, data, caps, nullptr, reply, nullptr) != 0 || reply[1] != NM_INPUT_OK) {
        (void)nomad_cap_revoke((uint64_t)lane);
        (void)nomad_cap_destroy_owned((uint64_t)lane);
        return -4;
    }
    seat->wake = (uint64_t)lane;
    return 0;
}

int nm_seat_alive(struct nm_seat *seat) {
    if (seat->capacity == 0)
        return 0;
    const uint64_t data[4] = {NM_INPUT_OP_LIST_DEVICES, 4, 0, 0};
    uint64_t reply[4], cap = NM_VOID_CAP;
    const int rc = nm_session_call_deadline(&seat->owner, data, nullptr, nullptr, reply, &cap, nm_deadline_ms(1000));
    if (cap != NM_VOID_CAP)
        (void)nomad_cap_destroy(cap);
    return rc == 0 && seat->owner.generation == 0;
}

size_t nm_seat_poll(struct nm_seat *seat, struct nm_input_event *out, size_t max) {
    if (seat->capacity == 0)
        return 0;
    if (seat->wake)
        (void)nm_drain(seat->wake);
    uint64_t *ctl = (uint64_t *)(uintptr_t)(seat->ring_va + EVENT_CTL);
    uint64_t tail = __atomic_load_n(&ctl[1], __ATOMIC_RELAXED);
    uint64_t head = __atomic_load_n(&ctl[0], __ATOMIC_SEQ_CST);
    if (head - tail > seat->capacity) /* a lying producer: resync */
        tail = head;
    size_t n = 0;
    const uint8_t *data = (const uint8_t *)(uintptr_t)(seat->ring_va + EVENT_DATA);
    while (n < max && head - tail >= NM_INPUT_EVENT_LEN) {
        nm_input_event_decode(&out[n], data + tail % seat->capacity, NM_INPUT_EVENT_LEN);
        tail += NM_INPUT_EVENT_LEN;
        n++;
    }
    __atomic_store_n(&ctl[1], tail, __ATOMIC_SEQ_CST);
    return n;
}

/* --- srv-auth ------------------------------------------------------------ */

int64_t nm_auth_logon_fs(struct nm_session *auth, const char *name, const char *pass, size_t pass_len,
                         uint64_t scratch_va, uint64_t *session, uint64_t *fs_cap) {
    if (fs_cap)
        *fs_cap = NM_VOID_CAP;
    size_t nlen = strlen(name);
    if (nlen > NM_AUTH_NAME_MAX || pass_len > NM_AUTH_CRED_MAX)
        return -1;
    uint8_t packed[16] = {0};
    memcpy(packed, name, nlen);
    uint64_t data[4] = {1 /* AUTH_OP_LOGON */, 3, 0, 0};
    memcpy(&data[2], packed, 8);
    memcpy(&data[3], packed + 8, 8);

    int64_t frame = nm_frame_alloc(0);
    if (failed(frame))
        return -1;
    if (failed(nm_map((uint64_t)frame, 1, scratch_va, NOMAD_MAP_CACHE_DEFAULT))) {
        nomad_cap_destroy_owned((uint64_t)frame);
        return -1;
    }
    uint8_t *page = (uint8_t *)(uintptr_t)scratch_va;
    memset(page, 0, PAGE);
    memcpy(page, pass, pass_len);
    nm_unmap(scratch_va, PAGE);

    /* The server reads a reference: a read-only one moves, our owned
     * frame goes away with the call. */
    int64_t ref = nomad_cap_mint((uint64_t)frame, NOMAD_CAP_OWNED,
                                 NOMAD_RIGHT_READ | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    if (failed(ref)) {
        nomad_cap_destroy_owned((uint64_t)frame);
        return -1;
    }
    uint64_t caps[4] = {(uint64_t)ref, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    uint64_t reply[4];
    uint64_t got_fs_cap = NM_VOID_CAP;
    int rc = nm_session_call(auth, data, caps, nullptr, reply, &got_fs_cap);
    nomad_cap_destroy_owned((uint64_t)frame);
    if (rc != 0) {
        if (got_fs_cap != NM_VOID_CAP)
            nomad_cap_destroy(got_fs_cap);
        return -1;
    }
    *session = reply[2];
    if (fs_cap) {
        *fs_cap = got_fs_cap;
    } else if (got_fs_cap != NM_VOID_CAP) {
        nomad_cap_destroy(got_fs_cap);
    }
    return (int64_t)reply[1];
}

int64_t nm_auth_logon(struct nm_session *auth, const char *name, const char *pass, size_t pass_len,
                      uint64_t scratch_va, uint64_t *session) {
    return nm_auth_logon_fs(auth, name, pass, pass_len, scratch_va, session, nullptr);
}

/* --- SRV.Auth's user plane ------------------------------------------- */

int nm_users_open(struct nm_session *s, uint64_t ring_va) {
    for (unsigned i = 0;; i++) {
        const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, 0, i);
        if (!e)
            return -1;
        if ((e->badge >> 48) == (uint64_t)('a' | 'u' << 8))
            return nm_session_open(s, e->handle, ring_va);
    }
}

int64_t nm_users_call(struct nm_session *s, uint64_t op, uint64_t a, uint64_t b, void *frame, size_t len,
                      uint64_t scratch_va, uint64_t out[2]) {
    static uint64_t tag = 1;
    uint64_t data[4] = {op, ++tag, a, b};
    uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    int64_t page_frame = -1;
    if (frame) {
        if (len > PAGE)
            return -1;
        page_frame = nm_frame_alloc(0);
        if (failed(page_frame))
            return -1;
        if (failed(nm_map((uint64_t)page_frame, 1, scratch_va, NOMAD_MAP_CACHE_DEFAULT))) {
            nomad_cap_destroy_owned((uint64_t)page_frame);
            return -1;
        }
        uint8_t *page = (uint8_t *)(uintptr_t)scratch_va;
        memset(page, 0, PAGE);
        memcpy(page, frame, len);
        int64_t ref = nomad_cap_mint((uint64_t)page_frame, NOMAD_CAP_OWNED,
                                     NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
        if (failed(ref)) {
            memset(page, 0, PAGE);
            nm_unmap(scratch_va, PAGE);
            nomad_cap_destroy_owned((uint64_t)page_frame);
            return -1;
        }
        caps[0] = (uint64_t)ref;
    }
    uint64_t reply[4] = {0};
    int rc = nm_session_call(s, data, caps, nullptr, reply, nullptr);
    if (frame) {
        uint8_t *page = (uint8_t *)(uintptr_t)scratch_va;
        memcpy(frame, page, len);
        memset(page, 0, PAGE);
        nm_unmap(scratch_va, PAGE);
        nomad_cap_destroy_owned((uint64_t)page_frame);
    }
    if (rc != 0 || reply[0] != data[1])
        return -1;
    if (out) {
        out[0] = reply[2];
        out[1] = reply[3];
    }
    return (int64_t)reply[1];
}

/* --- The file server's media words ------------------------------------ */

int nm_media_open(struct nm_session *s, uint64_t ring_va) {
    for (unsigned i = 0;; i++) {
        const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, 0, i);
        if (!e)
            return -1;
        if ((e->badge >> 48) == (uint64_t)('f' | 'm' << 8))
            return nm_session_open(s, e->handle, ring_va);
    }
}

int64_t nm_media_call(struct nm_session *s, uint64_t op, uint64_t a, uint64_t b, void *frame, size_t len,
                      uint64_t scratch_va, uint64_t out[2]) {
    return nm_users_call(s, op, a, b, frame, len, scratch_va, out);
}

/* --- SRV.Dev's catalog ------------------------------------------------ */

int nm_dev_open(struct nm_session *s, uint64_t ring_va) {
    for (unsigned i = 0;; i++) {
        const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, 0, i);
        if (!e)
            return -1;
        if ((e->badge >> 48) == (uint64_t)('d' | 'v' << 8))
            return nm_session_open(s, e->handle, ring_va);
    }
}

int64_t nm_dev_tree(struct nm_session *s, uint64_t page_va, const struct nm_dev_tree_header **head,
                    const struct nm_dev_tree_record **records) {
    static uint64_t tag = 1;
    uint64_t data[4] = {NM_DEV_OP_TREE, ++tag, 0, 0};
    uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    uint64_t reply[4] = {0};
    uint64_t page = NM_VOID_CAP;
    *head = nullptr;
    *records = nullptr;
    if (nm_session_call(s, data, caps, nullptr, reply, &page) != 0 || reply[0] != data[1])
        return -1;
    if (reply[1] != NM_DEV_OK || reply[2] == 0)
        return (int64_t)reply[1];
    if (page == NM_VOID_CAP || page == 0 || failed(nm_map_ro(page, page_va)))
        return (int64_t)NM_DEV_E_NO_MEMORY;
    const struct nm_dev_tree_header *h = (const struct nm_dev_tree_header *)(uintptr_t)page_va;
    if (h->magic != NM_DEV_TREE_MAGIC || h->version != NM_DEV_TREE_VERSION) {
        nm_unmap(page_va, PAGE);
        return (int64_t)NM_DEV_E_NO_MEMORY;
    }
    *head = h;
    *records = (const struct nm_dev_tree_record *)(h + 1);
    return (int64_t)NM_DEV_OK;
}

/* --- SRV.Exec --------------------------------------------------------- */

int nm_pm_open(struct nm_pm *pm, uint64_t ring_va) {
    const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, NM_PM_BRAND, 0);
    pm->tag = 1;
    return e ? nm_session_open(&pm->s, e->handle, ring_va) : -1;
}

void nm_pm_close(struct nm_pm *pm) { nm_session_close(&pm->s); }

int64_t nm_pm_call_caps(struct nm_pm *pm, uint64_t op, uint64_t arg, uint64_t arg2, const uint64_t caps[4],
                        uint64_t out[2], uint64_t *reply_cap) {
    const uint64_t tag = pm->tag++;
    const uint64_t data[4] = {op, tag, arg, arg2};
    uint64_t reply[4];
    if (nm_session_call(&pm->s, data, caps, nullptr, reply, reply_cap) != 0 || reply[0] != tag)
        return -1;
    out[0] = reply[2];
    out[1] = reply[3];
    return (int64_t)reply[1];
}

int64_t nm_pm_call(struct nm_pm *pm, uint64_t op, uint64_t arg, uint64_t arg2, uint64_t out[2]) {
    const uint64_t tag = pm->tag++;
    const uint64_t data[4] = {op, tag, arg, arg2};
    uint64_t reply[4];
    if (nm_session_call(&pm->s, data, nullptr, nullptr, reply, nullptr) != 0 || reply[0] != tag)
        return -1;
    out[0] = reply[2];
    out[1] = reply[3];
    return (int64_t)reply[1];
}
