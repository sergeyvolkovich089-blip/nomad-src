/* libnomad-c: see <nomad/stream.h>. The frame and the doorbell words are
 * those of lib/libnomad/src/ring.rs and lib/libwayland/src/conn.rs. */
#include <nomad/stream.h>

#include <nomad.h>
#include <string.h>

#define PAGE 4096u
#define INBOX_CAPACITY 128u /* a client's CAPs of a few messages, and KICKs */

typedef struct nm_stream_header header;
typedef struct nm_stream_ring_ctl ring_ctl;

/* --- The rings --------------------------------------------------------- */

int nm_stream_rings(void *base, size_t len, int make, struct nm_stream_ring *c2s, struct nm_stream_ring *s2c) {
    unsigned char *at = base;
    if (len < 2 * NM_STREAM_DATA_OFFSET || ((uintptr_t)base & 63) != 0)
        return -1;
    /* From the real size, never from the header. */
    uint64_t capacity = ((len - NM_STREAM_DATA_OFFSET) / 2) & ~UINT64_C(63);
    volatile header *h = (volatile header *)base;
    if (make) {
        memset(base, 0, NM_STREAM_DATA_OFFSET);
        unsigned order = 0;
        while (((size_t)PAGE << order) < len)
            order++;
        h->version = NM_STREAM_FRAME_VERSION;
        h->order = order;
        h->capacity = capacity;
        h->magic = NM_STREAM_MAGIC;
    } else if (h->magic != NM_STREAM_MAGIC || h->version != NM_STREAM_FRAME_VERSION || h->capacity != capacity) {
        return -1;
    }
    *c2s = (struct nm_stream_ring){(ring_ctl *)(at + NM_STREAM_C2S_RING), at + NM_STREAM_DATA_OFFSET, capacity};
    *s2c = (struct nm_stream_ring){(ring_ctl *)(at + NM_STREAM_S2C_RING), at + NM_STREAM_DATA_OFFSET + capacity,
                                   capacity};
    return 0;
}

int64_t nm_stream_ring_write(struct nm_stream_ring *r, const void *src, size_t n) {
    uint64_t head = __atomic_load_n(&r->ctl->head, __ATOMIC_RELAXED);
    uint64_t used = head - __atomic_load_n(&r->ctl->tail, __ATOMIC_SEQ_CST);
    if (used > r->capacity)
        return -1;
    if (n > r->capacity - used)
        n = (size_t)(r->capacity - used);
    size_t at = (size_t)(head % r->capacity), first = (size_t)r->capacity - at;
    if (first > n)
        first = n;
    memcpy(r->data + at, src, first);
    memcpy(r->data, (const unsigned char *)src + first, n - first);
    __atomic_store_n(&r->ctl->head, head + n, __ATOMIC_SEQ_CST);
    return (int64_t)n;
}

int64_t nm_stream_ring_read(struct nm_stream_ring *r, void *dst, size_t n) {
    uint64_t tail = __atomic_load_n(&r->ctl->tail, __ATOMIC_RELAXED);
    uint64_t used = __atomic_load_n(&r->ctl->head, __ATOMIC_SEQ_CST) - tail;
    if (used > r->capacity)
        return -1;
    if (n > used)
        n = (size_t)used;
    size_t at = (size_t)(tail % r->capacity), first = (size_t)r->capacity - at;
    if (first > n)
        first = n;
    memcpy(dst, r->data + at, first);
    memcpy((unsigned char *)dst + first, r->data, n - first);
    __atomic_store_n(&r->ctl->tail, tail + n, __ATOMIC_SEQ_CST);
    return (int64_t)n;
}

/* --- Doors ------------------------------------------------------------- */

uint64_t nm_stream_desktop_door(void) {
    const struct nm_entry *e;
    for (unsigned i = 0; (e = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++)
        if (e->badge >> 48 == (uint64_t)('w' | 'l' << 8))
            return e->handle;
    return 0;
}

uint64_t nm_stream_own_door(void) {
    /* A desktop srv-exec started has two: every program's own, where its
     * signals come, and the one its programs knock at. */
    const struct nm_entry *e, *first = nullptr;
    for (unsigned i = 0; (e = nm_tranche_find(NM_ROLE_DOORBELL, 0, i)); i++) {
        if (e->badge == NM_TAG('w', 'a', 'y', 'l'))
            return e->handle;
        if (!first)
            first = e;
    }
    return first ? first->handle : 0;
}

/* --- Words ------------------------------------------------------------- */

static uint64_t word_of(uint64_t kind, uint64_t aux) { return kind << 56 | (aux & ((UINT64_C(1) << 56) - 1)); }

static int would_block(int64_t r) { return r == -(int64_t)NOMAD_E_IPC_WOULD_BLOCK; }

/* `mode`: NM_CAP_*, or -1 for a plain word. */
static int64_t try_send(uint64_t door, uint64_t word, uint64_t cap, int mode) {
    if (mode < 0)
        return nomad_ipc_try_send(door, NOMAD_CAP_REF, word);
    return nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, door, (uint64_t)NOMAD_CAP_REF, word, cap,
                          (uint64_t)(mode == NM_CAP_COPY_OWNED || mode == NM_CAP_MOVE_OWNED ? NOMAD_CAP_OWNED
                                                                                           : NOMAD_CAP_REF),
                          mode == NM_CAP_COPY_OWNED ? NOMAD_IPC_CAP_COPY : 0);
}

/* One word of a channel, with the capability that came along. */
static int64_t try_recv(uint64_t chan, int owned, uint64_t *badge, uint64_t *cap) {
    uint64_t buf[2] = {0, 0}; /* one capability per word */
    int64_t r = nomad_ipc_try_recv_buf(chan, owned ? NOMAD_CAP_OWNED : NOMAD_CAP_REF, (uint64_t)(uintptr_t)buf, 2,
                                       badge);
    *cap = r >= 0 && buf[0] >= 1 ? buf[1] : NM_VOID_CAP;
    return r;
}

static void let_go(uint64_t cap) {
    if (cap != NM_VOID_CAP)
        (void)nomad_cap_destroy(cap);
}

/* --- The connection ---------------------------------------------------- */

/* A channel of our own and the one sender of it: when the peer drops that
 * sender, or dies with it, the kernel closes the channel. */
static int make_inbox(struct nm_stream *s, struct nm_waiter *w, uint64_t bit, uint64_t *sender) {
    int64_t inbox = nomad_ipc_channel_create(INBOX_CAPACITY);
    if (inbox < 0)
        return -1;
    int64_t ref = -1;
    if (nomad_ipc_channel_orphan_close((uint64_t)inbox) >= 0 && nm_waiter_watch(w, (uint64_t)inbox, 1, bit) >= 0)
        ref = nomad_cap_mint((uint64_t)inbox, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    if (ref < 0) {
        (void)nomad_cap_revoke((uint64_t)inbox);
        return -1;
    }
    s->inbox = (uint64_t)inbox;
    *sender = (uint64_t)ref;
    return 0;
}

/* The client's frame: its size from the kernel, the mapping pinned, so a
 * client that takes the memory back cannot fault us. */
static int attach(struct nm_stream *s, uint64_t frame) {
    nomad_cap_info_t info = {0};
    if (nomad_cap_info(frame, NOMAD_CAP_REF, &info, sizeof info) < 0 || info.object_type != NOMAD_KOBJ_FRAME_RANGE)
        return -1;
    uint64_t len = (info.status >> 32) * PAGE;
    if (len == 0 || len > NM_STREAM_SPAN || nm_map_peer(frame, s->va) < 0)
        return -1;
    if (nm_stream_rings((void *)(uintptr_t)s->va, (size_t)len, 0, &s->rx, &s->tx) != 0) {
        nm_unmap(s->va, len);
        return -1;
    }
    s->len = (size_t)len;
    return 0;
}

/* Every word waiting in our channel - up to a full queue of capabilities:
 * the rest waits there, and its sender with it. */
static void drain(struct nm_stream *s) {
    while (!s->gone && s->caps_count < NM_STREAM_CAPS) {
        uint64_t badge, cap;
        int64_t r = try_recv(s->inbox, 1, &badge, &cap);
        if (would_block(r))
            return;
        if (r < 0) {
            s->gone = 1; /* closed: nobody holds the sender any more */
            return;
        }
        switch ((uint64_t)r >> 56) {
        case NM_STREAM_FRAME:
            if (s->len != 0 || s->frame != NM_VOID_CAP || cap == NM_VOID_CAP || attach(s, cap) != 0)
                s->gone = 1;
            break;
        case NM_STREAM_CAP:
            if (cap == NM_VOID_CAP) {
                s->gone = 1;
                break;
            }
            s->caps[(s->caps_first + s->caps_count++) % NM_STREAM_CAPS] = cap;
            cap = NM_VOID_CAP;
            break;
        case NM_STREAM_BYE:
            s->gone = 1;
            break;
        default: /* KICK: the caller looks at the rings anyway */
            break;
        }
        let_go(cap);
    }
}

int nm_stream_connect(struct nm_stream *s, uint64_t door, uint64_t dialect, uint64_t va, struct nm_waiter *w,
                      uint64_t bit, uint64_t deadline) {
    *s = (struct nm_stream){.va = va, .inbox = NM_VOID_CAP, .door = NM_VOID_CAP, .frame = NM_VOID_CAP};
    uint64_t sender;
    if (make_inbox(s, w, bit, &sender) != 0)
        return -1;
    int64_t r;
    while (would_block(r = try_send(door, word_of(NM_STREAM_CONNECT, dialect), sender, NM_CAP_MOVE_REF)) &&
           (uint64_t)nomad_time_now() < deadline)
        nm_sleep_ms(5); /* the server's queue is full */
    if (r < 0) {
        let_go(sender);
        nm_stream_close(s);
        return -1;
    }
    for (;;) {
        uint64_t badge, cap;
        r = try_recv(s->inbox, 1, &badge, &cap);
        if (r >= 0 && (uint64_t)r >> 56 == NM_STREAM_ACCEPT && cap != NM_VOID_CAP) {
            s->door = cap;
            break;
        }
        if (r >= 0)
            let_go(cap);
        if (!would_block(r) || (uint64_t)nomad_time_now() >= deadline) { /* refused, closed or late */
            nm_stream_close(s);
            return -1;
        }
        (void)nm_waiter_wait(w, deadline);
    }
    size_t len = (size_t)PAGE << NM_STREAM_ORDER;
    int64_t frame = nm_frame_alloc(NM_STREAM_ORDER);
    if (frame >= 0) {
        s->frame = (uint64_t)frame;
        if (nm_map(s->frame, 1, va, NOMAD_MAP_CACHE_DEFAULT) >= 0) {
            s->len = len;
            if (nm_stream_rings((void *)(uintptr_t)va, len, 1, &s->tx, &s->rx) == 0 &&
                try_send(s->door, word_of(NM_STREAM_FRAME, len / PAGE), s->frame, NM_CAP_COPY_OWNED) >= 0)
                return 0;
        }
    }
    nm_stream_close(s);
    return -1;
}

int nm_stream_listen(uint64_t listener, int owned, struct nm_stream_caller *caller) {
    for (;;) {
        uint64_t badge, cap;
        int64_t r = try_recv(listener, owned, &badge, &cap);
        if (r < 0)
            return 0;
        if ((uint64_t)r >> 56 == NM_STREAM_CONNECT && cap != NM_VOID_CAP) {
            *caller = (struct nm_stream_caller){.sender = cap, .badge = badge,
                                                .dialect = (uint64_t)r & ((UINT64_C(1) << 56) - 1)};
            return 1;
        }
        let_go(cap); /* a public door takes nothing else */
    }
}

void nm_stream_refuse(const struct nm_stream_caller *caller, uint64_t why) {
    (void)try_send(caller->sender, word_of(NM_STREAM_REFUSE, why), 0, -1);
    let_go(caller->sender);
}

int nm_stream_accept(struct nm_stream *s, const struct nm_stream_caller *caller, uint64_t va, struct nm_waiter *w,
                     uint64_t bit) {
    *s = (struct nm_stream){.va = va, .inbox = NM_VOID_CAP, .door = caller->sender, .frame = NM_VOID_CAP,
                            .peer = caller->badge};
    uint64_t sender;
    if (make_inbox(s, w, bit, &sender) == 0) {
        /* Its channel is empty: a caller that does not take the word is
         * no client. */
        if (try_send(s->door, word_of(NM_STREAM_ACCEPT, 0), sender, NM_CAP_MOVE_REF) >= 0)
            return 0;
        let_go(sender);
    }
    nm_stream_close(s);
    return -1;
}

/* A KICK, unless one is under way. */
static void kick(struct nm_stream *s) {
    if (__atomic_exchange_n(&s->tx.ctl->notify, 1, __ATOMIC_SEQ_CST) != 0)
        return;
    int64_t r = try_send(s->door, word_of(NM_STREAM_KICK, 0), 0, -1);
    if (would_block(r)) /* a full channel wakes the peer as well; kick again later */
        __atomic_store_n(&s->tx.ctl->notify, 0, __ATOMIC_SEQ_CST);
    else if (r < 0)
        s->gone = 1;
}

int64_t nm_stream_write(struct nm_stream *s, const void *src, size_t n) {
    drain(s);
    if (s->gone)
        return -1;
    if (s->len == 0 || n == 0)
        return 0;
    int64_t done = nm_stream_ring_write(&s->tx, src, n);
    if (done >= 0 && (size_t)done < n) {
        /* Ask for room, then look again: either we see the room or the
         * reader sees the request. */
        __atomic_store_n(&s->tx.ctl->want_space, 1, __ATOMIC_SEQ_CST);
        int64_t more = nm_stream_ring_write(&s->tx, (const unsigned char *)src + done, n - (size_t)done);
        done = more < 0 ? more : done + more;
        if (done >= 0 && (size_t)done == n)
            __atomic_store_n(&s->tx.ctl->want_space, 0, __ATOMIC_SEQ_CST);
    }
    if (done < 0) {
        s->gone = 1;
        return -1;
    }
    if (done > 0)
        kick(s);
    return done;
}

int64_t nm_stream_read(struct nm_stream *s, void *dst, size_t n) {
    drain(s);
    if (s->len == 0)
        return s->gone ? -1 : 0;
    /* Before reading: bytes that come after it kick again. */
    __atomic_store_n(&s->rx.ctl->notify, 0, __ATOMIC_SEQ_CST);
    int64_t got = nm_stream_ring_read(&s->rx, dst, n);
    if (got < 0) {
        s->gone = 1;
        return -1;
    }
    if (got > 0 && !s->gone && __atomic_load_n(&s->rx.ctl->want_space, __ATOMIC_SEQ_CST) != 0 &&
        __atomic_exchange_n(&s->rx.ctl->want_space, 0, __ATOMIC_SEQ_CST) != 0)
        (void)try_send(s->door, word_of(NM_STREAM_KICK, 0), 0, -1);
    /* A message's capabilities come right before its bytes: a full queue
     * and no bytes is a peer that only sends capabilities. */
    if (got == 0 && n > 0 && s->caps_count == NM_STREAM_CAPS)
        s->gone = 1;
    /* What a peer wrote before it left is still ours. */
    return got == 0 && n > 0 && s->gone ? -1 : got;
}

int nm_stream_send_cap(struct nm_stream *s, uint64_t cap, int mode) {
    drain(s);
    if (s->gone)
        return -1;
    if (s->len == 0)
        return 0;
    int64_t r = try_send(s->door, word_of(NM_STREAM_CAP, 0), cap, mode);
    return r >= 0 ? 1 : would_block(r) ? 0 : -1;
}

int nm_stream_take_cap(struct nm_stream *s, uint64_t *cap) {
    if (s->caps_count == 0)
        drain(s);
    if (s->caps_count == 0)
        return 0;
    *cap = s->caps[s->caps_first];
    s->caps_first = (s->caps_first + 1) % NM_STREAM_CAPS;
    s->caps_count--;
    return 1;
}

void nm_stream_close(struct nm_stream *s) {
    if (s->door != NM_VOID_CAP) {
        if (!s->gone)
            (void)try_send(s->door, word_of(NM_STREAM_BYE, 0), 0, -1);
        let_go(s->door);
    }
    while (s->caps_count > 0) {
        let_go(s->caps[s->caps_first]);
        s->caps_first = (s->caps_first + 1) % NM_STREAM_CAPS;
        s->caps_count--;
    }
    if (s->len != 0)
        nm_unmap(s->va, s->len);
    /* Revoked, not destroyed: the peer may still hold references, and a
     * destroy is refused then. */
    if (s->frame != NM_VOID_CAP)
        (void)nomad_cap_revoke(s->frame);
    if (s->inbox != NM_VOID_CAP)
        (void)nomad_cap_revoke(s->inbox);
    *s = (struct nm_stream){.inbox = NM_VOID_CAP, .door = NM_VOID_CAP, .frame = NM_VOID_CAP, .gone = 1};
}
