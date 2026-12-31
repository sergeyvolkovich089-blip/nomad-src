/* Host tests for libnomad-c's stream.c over a model of the kernel. */
#include <nomad/stream.h>

#include <nomad.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures, checks;

#define CHECK(cond)                                                                                     \
    do {                                                                                                \
        checks++;                                                                                       \
        if (!(cond)) {                                                                                  \
            failures++;                                                                                 \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);                   \
        }                                                                                               \
    } while (0)

/* --- The kernel model -------------------------------------------------- */

#define OBJECTS 64
#define HANDLES 1024
#define QUEUE 128

struct message {
    uint64_t word, badge, cap; /* cap: an object + 1, 0 = none */
};
static struct object {
    enum { FREE, CHANNEL, FRAME_RANGE } kind;
    int refs, closed, orphan_close, owned;
    size_t head, count, capacity;
    struct message queue[QUEUE];
    unsigned pages;
    void *memory;
    int mapped;
} objects[OBJECTS];
static struct handle {
    int object; /* + 1; 0 = free */
    int owned;
    uint64_t badge;
} handles[HANDLES];
static int sends; /* kernel messages */
/* Where a mapping really is: stream.c takes the address it is told, so the
 * tests hand it memory of their own and "mapping" copies nothing - the
 * frame's memory is the address of its first mapping. */
static void *first_map;

static int64_t put(int object, int owned, uint64_t badge) {
    for (int i = 1; i < HANDLES; i++)
        if (!handles[i].object) {
            handles[i] = (struct handle){object + 1, owned, badge};
            if (!owned)
                objects[object].refs++;
            return i;
        }
    abort();
}
static struct object *get(uint64_t h) {
    return h < HANDLES && handles[h].object ? &objects[handles[h].object - 1] : nullptr;
}
static int make(int kind) {
    for (int i = 0; i < OBJECTS; i++)
        if (objects[i].kind == FREE) {
            objects[i] = (struct object){.kind = kind, .owned = 1};
            return i;
        }
    abort();
}
static void unref(int object) {
    struct object *o = &objects[object];
    if (--o->refs == 0 && o->orphan_close)
        o->closed = 1;
}

int64_t nomad_ipc_channel_create(uint64_t capacity) {
    int o = make(CHANNEL);
    objects[o].capacity = capacity < QUEUE ? capacity : QUEUE;
    return put(o, 1, 0);
}
int64_t nomad_ipc_channel_orphan_close(nomad_cap_t chan) {
    get(chan)->orphan_close = 1;
    return 0;
}
int64_t nomad_cap_mint(nomad_cap_t src, enum nomad_cap_kind kind, uint32_t rights, uint64_t badge) {
    (void)kind, (void)rights;
    return get(src) ? put(handles[src].object - 1, 0, badge) : -101;
}
int64_t nomad_cap_destroy(nomad_cap_t cap) {
    if (!get(cap) || handles[cap].owned)
        return -101;
    int object = handles[cap].object - 1;
    handles[cap].object = 0;
    unref(object);
    return 0;
}
/* Everything goes: the references, what waits in the queue, the object. */
int64_t nomad_cap_revoke(nomad_cap_t cap) {
    struct object *o = get(cap);
    if (!o || !handles[cap].owned)
        return -101;
    int object = handles[cap].object - 1;
    for (; o->count; o->count--, o->head++)
        if (o->queue[o->head % QUEUE].cap)
            unref((int)o->queue[o->head % QUEUE].cap - 1);
    for (int i = 1; i < HANDLES; i++)
        if (handles[i].object == object + 1)
            handles[i].object = 0;
    *o = (struct object){0};
    return 0;
}
static int64_t send(uint64_t chan, uint64_t word, uint64_t cap, int copy) {
    struct object *o = get(chan);
    if (!o)
        return -101;
    if (o->closed)
        return -(int64_t)NOMAD_E_IPC_CLOSED;
    if (o->count == o->capacity)
        return -(int64_t)NOMAD_E_IPC_WOULD_BLOCK;
    struct message m = {word, handles[chan].badge, 0};
    if (cap) {
        m.cap = (uint64_t)handles[cap].object;
        if (copy)
            objects[m.cap - 1].refs++;
        else
            handles[cap].object = 0;
    }
    o->queue[(o->head + o->count++) % QUEUE] = m;
    sends++;
    return 0;
}
int64_t nomad_ipc_try_send(nomad_cap_t chan, enum nomad_cap_kind kind, uint64_t value) {
    (void)kind;
    return send(chan, value, 0, 0);
}
int64_t nomad_ipc_try_recv_buf(nomad_cap_t chan, enum nomad_cap_kind kind, uint64_t buf, uint64_t len,
                               uint64_t *badge) {
    (void)kind, (void)len;
    struct object *o = get(chan);
    if (!o)
        return -101;
    if (!o->count)
        return -(int64_t)(o->closed ? NOMAD_E_IPC_CLOSED : NOMAD_E_IPC_WOULD_BLOCK);
    struct message m = o->queue[o->head++ % QUEUE];
    o->count--;
    *badge = m.badge;
    uint64_t *out = (uint64_t *)(uintptr_t)buf;
    out[0] = m.cap != 0;
    if (m.cap) {
        out[1] = (uint64_t)put((int)m.cap - 1, 0, 0);
        objects[m.cap - 1].refs--; /* the message's own */
    }
    return (int64_t)m.word;
}
int64_t nomad_cap_info(nomad_cap_t cap, enum nomad_cap_kind kind, void *buf, uint64_t len) {
    (void)kind;
    struct object *o = get(cap);
    if (!o)
        return -101;
    nomad_cap_info_t info = {.object_type = o->kind == FRAME_RANGE ? NOMAD_KOBJ_FRAME_RANGE : 5,
                             .status = (uint64_t)o->pages << 32};
    memcpy(buf, &info, len);
    return (int64_t)len;
}
int64_t nomad_syscall6(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
    (void)a1, (void)a4;
    if (nr == NOMAD_SYS_IPC_TRY_SEND)
        return send(a0, a2, a3, a5 == NOMAD_IPC_CAP_COPY);
    abort();
}
static uint64_t now;
int64_t nomad_time_now(void) { return (int64_t)now; }

/* libnomad-c's nm.c, as far as stream.c asks for it. */
const struct nm_entry *nm_tranche_find(uint64_t role, uint64_t badge, unsigned nth) {
    static const struct nm_entry self = {NM_ROLE_SELF_AS, 1, 0, 0};
    (void)badge, (void)nth;
    return role == NM_ROLE_SELF_AS ? &self : nullptr;
}
int64_t nm_frame_alloc(unsigned order) {
    int o = make(FRAME_RANGE);
    objects[o].pages = 1u << order;
    return put(o, 1, 0);
}
int64_t nm_map(uint64_t frame, int owned, uint64_t va, unsigned cache) {
    (void)owned, (void)cache;
    first_map = (void *)(uintptr_t)va;
    get(frame)->memory = first_map;
    get(frame)->mapped++;
    return 0;
}
int64_t nm_map_peer(uint64_t frame, uint64_t va) {
    /* The tests give both ends one address: see `pair`. */
    CHECK((void *)(uintptr_t)va == get(frame)->memory);
    get(frame)->mapped++;
    return 0;
}
void nm_unmap(uint64_t va, uint64_t len) { (void)va, (void)len; }
int64_t nm_waiter_watch(struct nm_waiter *w, uint64_t chan, int owned, uint64_t bit) {
    (void)w, (void)chan, (void)owned, (void)bit;
    return 0;
}

/* While the client waits, the server has its turn. */
static uint64_t listener, public_door;
static struct nm_stream server;
static struct nm_waiter waiter;
static enum { ACCEPT, REFUSE, SILENT } manners;
static uint64_t server_va;

static void server_turn(void) {
    struct nm_stream_caller caller;
    now++;
    if (manners == SILENT || !nm_stream_listen(listener, 1, &caller))
        return;
    CHECK(caller.badge == 77 && caller.dialect == NM_STREAM_DIALECT_GIRAFFA);
    if (manners == REFUSE)
        nm_stream_refuse(&caller, NM_STREAM_REFUSE_FULL);
    else
        CHECK(nm_stream_accept(&server, &caller, server_va, &waiter, 1) == 0);
}
uint64_t nm_waiter_wait(struct nm_waiter *w, uint64_t deadline) {
    (void)w, (void)deadline;
    server_turn();
    return 1;
}
void nm_sleep_ms(unsigned ms) {
    (void)ms;
    server_turn();
}

/* --- The tests --------------------------------------------------------- */

static _Alignas(4096) unsigned char memory[4096 << NM_STREAM_ORDER];

static int live_objects(void) {
    int n = 0;
    for (int i = 0; i < OBJECTS; i++)
        n += objects[i].kind != FREE;
    return n;
}
static int live_handles(void) {
    int n = 0;
    for (int i = 0; i < HANDLES; i++)
        n += handles[i].object != 0;
    return n;
}

static int meet(struct nm_stream *client) {
    listener = (uint64_t)nomad_ipc_channel_create(16);
    public_door = (uint64_t)nomad_cap_mint(listener, NOMAD_CAP_OWNED, 0, 77);
    server_va = (uint64_t)(uintptr_t)memory;
    now = 0;
    return nm_stream_connect(client, public_door, NM_STREAM_DIALECT_GIRAFFA, (uint64_t)(uintptr_t)memory, &waiter, 1,
                             10);
}
static void part(void) {
    (void)nomad_cap_revoke(listener);
    CHECK(live_objects() == 0);
    CHECK(live_handles() == 0);
}

static void test_ring(void) {
    static _Alignas(64) unsigned char frame[8192 + 4096];
    struct nm_stream_ring a, b, c, d;
    CHECK(nm_stream_rings(frame, 4096, 1, &a, &b) == -1);
    CHECK(nm_stream_rings(frame, sizeof frame, 0, &a, &b) == -1); /* not stamped */
    CHECK(nm_stream_rings(frame, sizeof frame, 1, &a, &b) == 0);
    CHECK(nm_stream_rings(frame, sizeof frame, 0, &c, &d) == 0);
    CHECK(a.capacity == 4096 && c.capacity == 4096 && a.data != b.data);
    CHECK(nm_stream_rings(frame, sizeof frame - 4096, 0, &c, &d) == -1); /* the header claims more */

    /* Every byte in order, over many turns of the ring. */
    unsigned char out[1500], in[1500];
    unsigned wrote = 0, read = 0;
    for (int turn = 0; turn < 500; turn++) {
        size_t want = (size_t)(turn * 37) % sizeof out + 1;
        for (size_t i = 0; i < want; i++)
            out[i] = (unsigned char)((wrote + i) * 7);
        int64_t n = nm_stream_ring_write(&a, out, want);
        CHECK(n >= 0);
        wrote += (unsigned)n;
        int64_t got = nm_stream_ring_read(&c, in, (size_t)(turn * 53) % sizeof in + 1);
        CHECK(got >= 0);
        for (int64_t i = 0; i < got; i++)
            if (in[i] != (unsigned char)((read + i) * 7)) {
                CHECK(!"bytes in order");
                return;
            }
        read += (unsigned)got;
    }
    CHECK(wrote > 5 * 4096 && wrote - read <= 4096);

    /* A peer that writes nonsense into the positions. */
    c.ctl->head = c.ctl->tail + 4097;
    CHECK(nm_stream_ring_read(&c, in, 1) == -1);
    CHECK(nm_stream_ring_write(&a, out, 1) == -1);
    c.ctl->head = c.ctl->tail - 1;
    CHECK(nm_stream_ring_read(&c, in, 1) == -1);
}

static void test_talk(void) {
    struct nm_stream client;
    manners = ACCEPT;
    CHECK(meet(&client) == 0);
    CHECK(server.peer == 77);
    char buf[64];
    /* The client may write before the server has seen the frame. */
    CHECK(nm_stream_write(&client, "hello", 5) == 5);
    CHECK(nm_stream_read(&server, buf, sizeof buf) == 5 && memcmp(buf, "hello", 5) == 0);
    CHECK(nm_stream_read(&server, buf, sizeof buf) == 0);
    CHECK(nm_stream_write(&server, "world!", 6) == 6);
    CHECK(nm_stream_read(&client, buf, 3) == 3 && nm_stream_read(&client, buf + 3, 60) == 3);
    CHECK(memcmp(buf, "world!", 6) == 0);

    /* Many small writes: one kick until the reader looks. */
    int before = sends;
    for (int i = 0; i < 100; i++)
        CHECK(nm_stream_write(&client, "x", 1) == 1);
    CHECK(sends == before + 1);
    CHECK(nm_stream_read(&server, buf, sizeof buf) == 64 && nm_stream_read(&server, buf, sizeof buf) == 36);

    /* What the peer wrote before it left arrives; then the end. */
    CHECK(nm_stream_write(&client, "bye", 3) == 3);
    nm_stream_close(&client);
    CHECK(nm_stream_write(&server, "?", 1) == -1);
    CHECK(nm_stream_read(&server, buf, sizeof buf) == 3);
    CHECK(nm_stream_read(&server, buf, sizeof buf) == -1);
    nm_stream_close(&server);
    part();
}

static void test_room(void) {
    struct nm_stream client;
    manners = ACCEPT;
    CHECK(meet(&client) == 0);
    /* More than the ring holds, in both hands: the writer gets a kick when
     * there is room again. */
    static unsigned char big[300000], got[300000];
    for (size_t i = 0; i < sizeof big; i++)
        big[i] = (unsigned char)(i * 31 >> 3);
    size_t sent = 0, taken = 0;
    while (taken < sizeof got) {
        int64_t n = nm_stream_write(&client, big + sent, sizeof big - sent);
        CHECK(n >= 0);
        sent += (size_t)n;
        struct object *mine = get(client.inbox);
        size_t waiting = mine->count;
        int64_t r = nm_stream_read(&server, got + taken, 20000);
        CHECK(r > 0);
        taken += (size_t)r;
        if (sent < sizeof big)
            CHECK(mine->count == waiting + 1);
        if (failures)
            break;
    }
    CHECK(memcmp(big, got, sizeof big) == 0);
    nm_stream_close(&client);
    nm_stream_close(&server);
    part();
}

static void test_caps(void) {
    struct nm_stream client;
    manners = ACCEPT;
    CHECK(meet(&client) == 0);
    uint64_t a = (uint64_t)nm_frame_alloc(1), b = (uint64_t)nm_frame_alloc(2), cap;
    CHECK(nm_stream_send_cap(&client, a, NM_CAP_COPY_OWNED) == 1);
    CHECK(nm_stream_send_cap(&client, b, NM_CAP_COPY_OWNED) == 1);
    CHECK(nm_stream_take_cap(&server, &cap) == 1 && get(cap)->pages == 2);
    (void)nomad_cap_destroy(cap);
    CHECK(nm_stream_take_cap(&server, &cap) == 1 && get(cap)->pages == 4);
    /* ... and one back, from a reference. */
    CHECK(nm_stream_send_cap(&server, cap, NM_CAP_MOVE_REF) == 1 && !get(cap));
    CHECK(nm_stream_take_cap(&server, &cap) == 0);
    CHECK(nm_stream_take_cap(&client, &cap) == 1 && get(cap)->pages == 4);
    (void)nomad_cap_destroy(cap);

    /* More at once than the queue holds: they wait in the channel. */
    for (int i = 0; i < 100; i++)
        CHECK(nm_stream_send_cap(&client, a, NM_CAP_COPY_OWNED) == 1);
    CHECK(nm_stream_write(&client, "x", 1) == 1);
    char x;
    CHECK(nm_stream_read(&server, &x, 1) == 1);
    int taken = 0;
    for (; nm_stream_take_cap(&server, &cap); taken++)
        (void)nomad_cap_destroy(cap);
    CHECK(taken == 100);

    /* A client that only sends capabilities is cut off, and nothing of
     * them stays behind. */
    unsigned n = 0;
    char c;
    while (n < 1000 && nm_stream_send_cap(&client, a, NM_CAP_COPY_OWNED) == 1)
        n++;
    CHECK(n == QUEUE); /* the channel's capacity: no more until they are taken */
    CHECK(nm_stream_read(&server, &c, 1) == -1 && server.gone);
    nm_stream_close(&server);
    CHECK(nm_stream_send_cap(&client, a, NM_CAP_COPY_OWNED) == -1);
    nm_stream_close(&client);
    (void)nomad_cap_revoke(a);
    (void)nomad_cap_revoke(b);
    part();
}

static void test_ends(void) {
    struct nm_stream client;
    /* Refused, and never answered. */
    manners = REFUSE;
    CHECK(meet(&client) == -1);
    part();
    manners = SILENT;
    CHECK(meet(&client) == -1);
    CHECK(now >= 10);
    part();

    /* A client that dies: the kernel drops its references, no BYE. */
    manners = ACCEPT;
    CHECK(meet(&client) == 0);
    char c;
    CHECK(nm_stream_read(&server, &c, 1) == 0);
    (void)nomad_cap_destroy(client.door);
    CHECK(nm_stream_read(&server, &c, 1) == -1);
    nm_stream_close(&server);
    (void)nomad_cap_revoke(client.frame);
    (void)nomad_cap_revoke(client.inbox);
    part();

    /* A second frame, or one that is no stream, ends the connection. */
    CHECK(meet(&client) == 0);
    CHECK(nm_stream_read(&server, &c, 1) == 0);
    CHECK(nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, client.door, 1, NM_STREAM_FRAME << 56, client.frame, 0,
                         NOMAD_IPC_CAP_COPY) == 0);
    CHECK(nm_stream_read(&server, &c, 1) == -1);
    nm_stream_close(&server);
    nm_stream_close(&client);
    part();
    CHECK(meet(&client) == 0);
    memory[0] ^= 1;
    CHECK(nm_stream_read(&server, &c, 1) == -1 && server.len == 0);
    nm_stream_close(&server);
    nm_stream_close(&client);
    part();

    /* Positions spoiled by the peer. */
    CHECK(meet(&client) == 0);
    CHECK(nm_stream_read(&server, &c, 1) == 0);
    client.tx.ctl->head = UINT64_C(1) << 40;
    CHECK(nm_stream_read(&server, &c, 1) == -1);
    nm_stream_close(&server);
    nm_stream_close(&client);
    part();
}

int main(void) {
    test_ring();
    test_talk();
    test_room();
    test_caps();
    test_ends();
    printf("stream: %d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
