/* libpad on the target: the client half of include/proto/pad.nidl (padconsole.h). */
#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/padconsole.h>
#include <nomad/padwire.h>
#include <nomad/proto/pad.h>

#include <stdio.h>
#include <string.h>

#define RING_BYTES ((size_t)4096 << NM_PAD_RING_ORDER)
/* A console that does not drain for this long is gone: give up. */
#define STALL_MS 5000u

struct console {
    uint64_t door;
    uint64_t reply; /* our reply channel: the console's ROOM_WORD lands here */
    struct pad_ring ring;
    struct nm_waiter waiter;
};

static struct console console;

/* What the program prints by itself (printf, the messages of a library)
 * belongs into the window too: the runtime (nomad-rt), which every native
 * program has, gives us each line of it. */
void __nomad_window_attach(void (*put)(const char *line, size_t n));
/* The pad of these lines: they come from any thread. */
static struct pad printed;

static void put_printed(const char *line, size_t n) {
    pad__wire_text(&printed, PAD_NORMAL, line, n);
}

static void lock(void *, bool on) {
    static int held;
    if (!on) {
        __atomic_store_n(&held, 0, __ATOMIC_RELEASE);
        return;
    }
    while (__atomic_exchange_n(&held, 1, __ATOMIC_ACQUIRE))
        nm_sleep_ms(1);
}

static void kick(void *ctx) {
    struct console *c = ctx;
    /* A full channel already holds a kick. */
    (void)nomad_ipc_try_send(c->door, NOMAD_CAP_REF, NM_PAD_OP_EVENT_KICK);
}

/* Whether the console is gone: it said so in the ring, or it died and the
 * kernel closed the room lane, whose only sender it held. Takes the words
 * that wait there, too. */
static bool gone(struct console *c) {
    uint64_t badge;
    int64_t word;
    for (unsigned n = 0; (word = nomad_ipc_try_recv(c->reply, NOMAD_CAP_OWNED, &badge)) >= 0 && n < 4096; n++) {}
    return word == -(int64_t)NOMAD_E_IPC_CLOSED ||
           __atomic_load_n((const uint32_t *)(c->ring.base + 36), __ATOMIC_ACQUIRE) != 0;
}

/* The ring is full at `stalled_tail` — the tail the failed write saw.
 * Sleep until the console moves tail past it (its ROOM_WORD wakes us)
 * or STALL_MS of silence passes. A drain that happened between the
 * write's failure and this call is caught here: the tail is compared
 * against the stalled position, never re-read at entry. */
static bool wait_room(void *ctx, uint64_t stalled_tail) {
    struct console *c = ctx;
    const uint64_t *tailp = (const uint64_t *)(c->ring.base + 24);
    uint64_t deadline = nm_deadline_ms(STALL_MS);
    for (;;) {
        /* Flag first, then look: a drain between the two is seen here,
         * a drain after sends ROOM_WORD. */
        if (pad_ring_want_room(&c->ring) != stalled_tail)
            return true;
        uint64_t bits = nm_waiter_wait(&c->waiter, deadline);
        bool lost = gone(c);
        if (__atomic_load_n(tailp, __ATOMIC_ACQUIRE) != stalled_tail)
            return true;
        if (lost || bits & NM_WAIT_TIMEOUT)
            return false;
    }
}

int pad_console_open(struct pad *p, uint64_t ring_va) {
    const struct nm_entry *e = nm_tranche_find(NM_PAD_ROLE_PAD, 0, 0);
    if (!e)
        return -1;
    int64_t reply = nomad_ipc_channel_create(4);
    if (reply < 0)
        return -1;
    (void)nomad_ipc_channel_orphan_close((uint64_t)reply); /* see gone() */
    int rc = -1;
    int64_t sender = nomad_cap_mint((uint64_t)reply, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    uint64_t word = NM_PAD_OP_OPEN | NM_PAD_VERSION << 8, badge;
    if (sender < 0)
        goto out;
    if (nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, e->handle, NOMAD_CAP_REF, word, (uint64_t)sender, NOMAD_CAP_REF, 0) < 0) {
        (void)nomad_cap_destroy((uint64_t)sender);
        goto out;
    }
    if (nomad_ipc_recv((uint64_t)reply, NOMAD_CAP_OWNED, &badge) != (int64_t)NM_PAD_OK)
        goto out;
    uint64_t caps[2] = {0};
    int64_t capacity = nomad_ipc_recv_buf((uint64_t)reply, NOMAD_CAP_OWNED, (uint64_t)(uintptr_t)caps, 2, &badge);
    if (capacity < 0 || caps[0] != 1) {
        /* The ring frame arrived with a refused OPEN: it is ours. */
        if (caps[0] >= 1 && caps[1] != 0 && caps[1] != NM_VOID_CAP)
            (void)nomad_cap_destroy(caps[1]);
        goto out;
    }
    /* The frame is the console's; pinned, it outlives a console that goes
     * away while this side still looks into the ring. */
    int64_t mapped = nm_map_peer(caps[1], ring_va);
    (void)nomad_cap_destroy(caps[1]);
    if (mapped < 0)
        goto out;
    struct pad_ring ring = {(unsigned char *)(uintptr_t)ring_va, 0};
    if (pad_ring_check(&ring, RING_BYTES) != 0 || ring.capacity != (uint64_t)capacity) {
        nm_unmap(ring_va, RING_BYTES);
        goto out;
    }
    console = (struct console){.door = e->handle, .reply = (uint64_t)reply, .ring = ring};
    if (nm_waiter_init(&console.waiter) != 0) {
        nm_unmap(ring_va, RING_BYTES);
        goto out;
    }
    if (nm_waiter_watch(&console.waiter, (uint64_t)reply, 1, 1) < 0) {
        (void)nomad_cap_destroy_owned(console.waiter.sync);
        nm_unmap(ring_va, RING_BYTES);
        goto out;
    }
    pad_open_wire(p, ring, (struct pad_wire_io){.kick = kick, .wait = wait_room, .ctx = &console, .lock = lock});
    printed = *p;
    __nomad_window_attach(put_printed);
    /* The reply channel stays: it is the room lane. */
    return 0;
out:
    (void)nomad_ipc_channel_close((uint64_t)reply, NOMAD_CAP_OWNED);
    (void)nomad_cap_destroy_owned((uint64_t)reply);
    return rc;
}

int pad_console_ask(struct pad *p, const char *prompt, bool secret, char *buf, size_t cap) {
    struct console *c = &console;
    if (cap == 0)
        return -1;
    buf[0] = 0;
    if (p->backend != PAD_BACKEND_WIRE || c->reply == 0 || p->closed)
        return -1;
    size_t len = strlen(prompt);
    for (;;) {
        bool want_kick;
        lock(c, true);
        enum pad_put st = pad_ring_put(&c->ring, NM_PAD_KIND_ASK, secret ? NM_PAD_ASK_SECRET : NM_PAD_ASK_LINE,
                                       prompt, len, &want_kick);
        lock(c, false);
        if (want_kick)
            kick(c);
        if (st == PAD_PUT_OK)
            break;
        if (st == PAD_PUT_CLOSED)
            return -1;
        uint64_t tail = __atomic_load_n((const uint64_t *)(c->ring.base + 24), __ATOMIC_ACQUIRE);
        if (!wait_room(c, tail))
            return -1;
    }
    for (;;) {
        int got = pad_ring_take_answer(&c->ring, buf, cap);
        if (got != -1)
            return got;
        if (gone(c))
            return -1; /* no answer will come */
        (void)nm_waiter_wait(&c->waiter, nm_deadline_ms(STALL_MS));
    }
}

int64_t pad_console_child(struct pad *p, uint64_t kind, const char *name, uint64_t *session) {
    struct console *c = &console;
    if (p->backend != PAD_BACKEND_WIRE || c->reply == 0 || p->closed)
        return -1;
    /* The name first: the console reads it when CHILD arrives. */
    char *at = (char *)c->ring.base + NM_PAD_NAME_OFFSET;
    size_t n = strlen(name);
    if (n > NM_PAD_NAME_MAX)
        n = NM_PAD_NAME_MAX;
    memcpy(at, name, n);
    at[n] = 0;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    int64_t lane = nomad_ipc_channel_create(2);
    if (lane < 0)
        return -1;
    (void)nomad_ipc_channel_orphan_close((uint64_t)lane); /* a console that dies now answers nobody */
    int64_t result = -1;
    int64_t sender = nomad_cap_mint((uint64_t)lane, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    uint64_t word = NM_PAD_OP_CHILD | kind << 8, badge = 0;
    if (sender < 0)
        goto out;
    if (nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, c->door, NOMAD_CAP_REF, word, (uint64_t)sender, NOMAD_CAP_REF, 0) < 0) {
        (void)nomad_cap_destroy((uint64_t)sender);
        goto out;
    }
    if (nomad_ipc_recv((uint64_t)lane, NOMAD_CAP_OWNED, &badge) != (int64_t)NM_PAD_OK)
        goto out;
    uint64_t caps[2] = {0};
    int64_t got = nomad_ipc_recv_buf((uint64_t)lane, NOMAD_CAP_OWNED, (uint64_t)(uintptr_t)caps, 2, &badge);
    if (got <= 0 || caps[0] != 1) {
        if (caps[0] >= 1 && caps[1] != 0 && caps[1] != NM_VOID_CAP)
            (void)nomad_cap_destroy(caps[1]);
        goto out;
    }
    *session = (uint64_t)got;
    result = (int64_t)caps[1];
out:
    (void)nomad_ipc_channel_close((uint64_t)lane, NOMAD_CAP_OWNED);
    (void)nomad_cap_destroy_owned((uint64_t)lane);
    return result;
}

void pad_console_child_end(struct pad *p, uint64_t session, int status) {
    if (p->backend != PAD_BACKEND_WIRE || console.reply == 0)
        return;
    uint64_t word = NM_PAD_OP_CHILD_END | (session & 0xFFFFFFFFu) << 8 | (uint64_t)(status & 0xFF) << 40;
    (void)nomad_ipc_try_send(console.door, NOMAD_CAP_REF, word);
}

bool pad_console_gone(const struct pad *p) {
    return p->backend != PAD_BACKEND_WIRE || console.reply == 0 || gone(&console);
}

uint32_t pad_console_cancels(const struct pad *p) {
    if (p->backend != PAD_BACKEND_WIRE || console.reply == 0)
        return 0;
    (void)nm_drain(console.reply);
    return __atomic_load_n((const uint32_t *)(console.ring.base + 48), __ATOMIC_ACQUIRE);
}

uint32_t pad_console_suspends(const struct pad *p) {
    if (p->backend != PAD_BACKEND_WIRE || console.reply == 0)
        return 0;
    (void)nm_drain(console.reply);
    return __atomic_load_n((const uint32_t *)(console.ring.base + 52), __ATOMIC_ACQUIRE);
}

void pad_console_child_show(struct pad *p, uint64_t session, bool front) {
    if (p->backend != PAD_BACKEND_WIRE || console.reply == 0)
        return;
    uint64_t word = NM_PAD_OP_CHILD_SHOW | (session & 0xFFFFFFFFu) << 8 | (uint64_t)front << 40;
    (void)nomad_ipc_try_send(console.door, NOMAD_CAP_REF, word);
}

uint64_t pad_console_wake(const struct pad *p) {
    return p->backend == PAD_BACKEND_WIRE ? console.waiter.sync : 0;
}

void pad_console_close(struct pad *p) {
    if (p->backend != PAD_BACKEND_WIRE || console.reply == 0)
        return;
    /* What stdio still holds is of the window. */
    (void)fflush(nullptr);
    __nomad_window_attach(nullptr);
    (void)nomad_ipc_try_send(console.door, NOMAD_CAP_REF, NM_PAD_OP_CLOSE);
    /* This side's own resources go back: the waiter's sleep handle,
     * the room lane and the ring mapping (the door is the tranche's
     * borrowed reference, not ours to destroy). */
    (void)nomad_cap_destroy_owned(console.waiter.sync);
    (void)nomad_ipc_channel_close(console.reply, NOMAD_CAP_OWNED);
    (void)nomad_cap_destroy_owned(console.reply);
    nm_unmap((uint64_t)(uintptr_t)console.ring.base, RING_BYTES);
    console = (struct console){0};
}
