/* libnomad-c: see <nomad/nm.h>. The transport mirrors
 * libnomad/src/session.rs (client half) and libc's fs.cpp; the wire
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

int nm_session_open(struct nm_session *s, uint64_t door, uint64_t ring_va) {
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
    int64_t sender = failed(reply) ? reply
                                   : nomad_cap_mint((uint64_t)reply, NOMAD_CAP_OWNED,
                                                    NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    /* CONNECT on the service door: the reply sender (moved). The
     * server answers ACCEPT on that lane with the connection's own
     * sender; the ring (a copy: the server maps it, it stays ours)
     * then rides CONNECT_REPLY on that sender. */
    if (!failed(sender)) {
        if (!failed(nomad_ipc_send_cap(door, NOMAD_CAP_REF, nm_doorbell(NM_DOOR_CONNECT, 1, 0, 0), (uint64_t)sender,
                                       NOMAD_CAP_REF, 0))) {
            uint64_t capbuf[5], badge;
            int64_t word;
            do {
                capbuf[0] = 0;
                word = nomad_ipc_recv_buf((uint64_t)reply, NOMAD_CAP_OWNED, (uint64_t)(uintptr_t)capbuf, 5, &badge);
            } while (!failed(word) && nm_doorbell_kind((uint64_t)word) == NM_DOOR_PROBE);
            if (!failed(word) && nm_doorbell_kind((uint64_t)word) == NM_DOOR_ACCEPT &&
                ((uint64_t)word & 0xFFFFFFFFu) == 0) {
                int own = nm_doorbell_caps((uint64_t)word) >= 1 && capbuf[0] >= 1;
                uint64_t conn = own ? capbuf[1] : door;
                if (!failed(nomad_ipc_send_cap(conn, NOMAD_CAP_REF, nm_doorbell(NM_DOOR_CONNECT_REPLY, 1, 0, NM_RING_PAGES),
                                               (uint64_t)ring, NOMAD_CAP_OWNED, 1))) {
                    *s = (struct nm_session){.door = conn, .own_door = own, .reply = (uint64_t)reply,
                                             .ring = (uint64_t)ring, .ring_va = ring_va};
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
        nomad_cap_destroy_owned((uint64_t)reply);
    nomad_cap_destroy_owned((uint64_t)ring);
    return -1;
}

void nm_session_close(struct nm_session *s) {
    if (!s->door)
        return;
    (void)nomad_ipc_send(s->door, NOMAD_CAP_REF, nm_doorbell(NM_DOOR_BYE, 0, 0, 0));
    if (s->own_door)
        nomad_cap_destroy(s->door);
    nomad_cap_destroy_owned(s->reply);
    nm_unmap(s->ring_va, NM_RING_PAGES * PAGE);
    nomad_cap_destroy_owned(s->ring);
    *s = (struct nm_session){0};
}

static int64_t send_cap(struct nm_session *s, uint64_t word, uint64_t cap, int mode) {
    switch (mode) {
    case NM_CAP_COPY_OWNED:
        return nomad_ipc_send_cap(s->door, NOMAD_CAP_REF, word, cap, NOMAD_CAP_OWNED, 1);
    case NM_CAP_MOVE_OWNED:
        return nomad_ipc_send_cap(s->door, NOMAD_CAP_REF, word, cap, NOMAD_CAP_OWNED, 0);
    default:
        return nomad_ipc_send_cap(s->door, NOMAD_CAP_REF, word, cap, NOMAD_CAP_REF, 0);
    }
}

int nm_session_call(struct nm_session *s, const uint64_t data[4], const uint64_t caps[4], const int modes[4],
                    uint64_t reply[4], uint64_t *reply_cap) {
    if (reply_cap)
        *reply_cap = NM_VOID_CAP;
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
        if (failed(nomad_ipc_send(s->door, NOMAD_CAP_REF, nm_doorbell(NM_DOOR_REQ, 0, seq, aux))))
            return -1;
    } else {
        if (failed(send_cap(s, nm_doorbell(NM_DOOR_REQ, k, seq, aux), caps[0], modes ? modes[0] : 0)))
            return -1;
        for (uint64_t i = 1; i < k; i++)
            if (failed(send_cap(s, nm_doorbell(NM_DOOR_TRAIN, 1, seq, aux), caps[i], modes ? modes[i] : 0)))
                return -1;
    }

    uint64_t capbuf[5] = {0};
    uint64_t badge;
    int64_t word;
    do { /* the server's liveness probes are dropped */
        capbuf[0] = 0;
        word = nomad_ipc_recv_buf(s->reply, NOMAD_CAP_OWNED, (uint64_t)(uintptr_t)capbuf, 5, &badge);
    } while (!failed(word) && nm_doorbell_kind((uint64_t)word) == NM_DOOR_PROBE);
    if (failed(word) || nm_doorbell_kind((uint64_t)word) != NM_DOOR_DONE)
        return -1;
    uint64_t announced = nm_doorbell_caps((uint64_t)word);
    uint64_t got = capbuf[0] < announced ? capbuf[0] : announced;
    if (got > 4)
        got = 4;
    for (uint64_t i = 0; i < got; i++) {
        if (i == 0 && reply_cap)
            *reply_cap = capbuf[1];
        else
            nomad_cap_destroy(capbuf[1 + i]);
    }
    for (uint64_t i = got; i < announced; i++) {
        capbuf[0] = 0;
        if (failed(nomad_ipc_recv_buf(s->reply, NOMAD_CAP_OWNED, (uint64_t)(uintptr_t)capbuf, 5, &badge)) ||
            capbuf[0] < 1)
            return -1;
        if (i == 0 && reply_cap)
            *reply_cap = capbuf[1];
        else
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

int nm_seat_open(struct nm_seat *seat, uint64_t admin_door, uint64_t owner_assign, uint64_t owner_door,
                 uint64_t session_va, uint64_t ring_va) {
    *seat = (struct nm_seat){0};
    struct nm_session admin;
    if (nm_session_open(&admin, admin_door, session_va) != 0)
        return -1;
    uint64_t data[4], caps[4], reply[4];
    struct nm_input_seat_assign_request assign = {.tag = 1, .seat = NM_INPUT_SEAT0, .owner = owner_assign};
    nm_input_seat_assign_request_encode(&assign, data, caps);
    if (nm_session_call(&admin, data, caps, nullptr, reply, nullptr) != 0)
        return -2;
    if (reply[1] != NM_INPUT_OK)
        return -3;

    return nm_seat_subscribe(seat, owner_door, session_va + 2 * PAGE, ring_va);
}

int nm_seat_subscribe(struct nm_seat *seat, uint64_t door, uint64_t session_va, uint64_t ring_va) {
    *seat = (struct nm_seat){0};
    if (nm_session_open(&seat->owner, door, session_va) != 0)
        return -4;
    unsigned order = NM_INPUT_CLIENT_RING_ORDER;
    int64_t ring = nm_frame_alloc(order);
    if (failed(ring))
        return -5;
    if (failed(nm_map((uint64_t)ring, 1, ring_va, NOMAD_MAP_CACHE_DEFAULT)))
        return -6;
    uint64_t data[4], caps[4], reply[4];
    struct nm_input_open_seat_request open = {.tag = 2, .seat = NM_INPUT_SEAT0, .ring = (uint64_t)ring};
    nm_input_open_seat_request_encode(&open, data, caps);
    const int modes[4] = {NM_CAP_COPY_OWNED, 0, 0, 0};
    if (nm_session_call(&seat->owner, data, caps, modes, reply, nullptr) != 0)
        return -7;
    if (reply[1] != NM_INPUT_OK)
        return -8;
    const volatile uint64_t *hdr = (const volatile uint64_t *)(uintptr_t)ring_va;
    if (hdr[0] != EVENT_MAGIC)
        return -9;
    seat->ring_va = ring_va;
    seat->capacity = hdr[2];
    return 0;
}

int nm_seat_wake(struct nm_seat *seat, struct nm_waiter *w, uint64_t bit) {
    if (seat->capacity == 0)
        return -1;
    int64_t lane = nomad_ipc_channel_create(2);
    if (lane < 0)
        return -2;
    int64_t sender = nomad_cap_mint((uint64_t)lane, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    if (sender < 0) {
        (void)nomad_cap_destroy_owned((uint64_t)lane);
        return -3;
    }
    uint64_t data[4], caps[4], reply[4];
    struct nm_input_set_wake_request req = {.tag = 3, .wake = (uint64_t)sender};
    nm_input_set_wake_request_encode(&req, data, caps);
    if (nm_session_call(&seat->owner, data, caps, nullptr, reply, nullptr) != 0 || reply[1] != NM_INPUT_OK) {
        (void)nomad_cap_destroy_owned((uint64_t)lane);
        return -4;
    }
    if (nm_waiter_watch(w, (uint64_t)lane, 1, bit) < 0) {
        (void)nomad_cap_destroy_owned((uint64_t)lane);
        return -5;
    }
    seat->wake = (uint64_t)lane;
    return 0;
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
