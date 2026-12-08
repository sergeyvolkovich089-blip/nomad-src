/* libpad on the target: the client half of proto/pad.nidl (padconsole.h). */
#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/padconsole.h>
#include <nomad/padwire.h>
#include <nomad/proto/pad.h>

#define RING_BYTES ((size_t)4096 << NM_PAD_RING_ORDER)
/* A console that does not drain for this long is gone: give up. */
#define STALL_MS 5000u
#define WAIT_MS 2u

struct console {
    uint64_t door;
    const uint64_t *tail; /* RingHeader.tail */
    uint64_t last_tail;
    unsigned stalled_ms;
};

static struct console console;

static void kick(void *ctx) {
    struct console *c = ctx;
    /* A full channel already holds a kick; the console also polls. */
    (void)nomad_ipc_try_send(c->door, NOMAD_CAP_REF, NM_PAD_OP_EVENT_KICK);
}

static bool wait_room(void *ctx) {
    struct console *c = ctx;
    uint64_t tail = __atomic_load_n(c->tail, __ATOMIC_ACQUIRE);
    if (tail != c->last_tail) {
        c->last_tail = tail;
        c->stalled_ms = 0;
    } else if ((c->stalled_ms += WAIT_MS) >= STALL_MS) {
        return false;
    }
    nm_sleep_ms(WAIT_MS);
    return true;
}

int pad_console_open(struct pad *p, uint64_t ring_va) {
    const struct nm_entry *e = nm_tranche_find(NM_PAD_ROLE_PAD, 0, 0);
    if (!e)
        return -1;
    int64_t reply = nomad_ipc_channel_create(4);
    if (reply < 0)
        return -1;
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
    if (capacity < 0 || caps[0] != 1)
        goto out;
    int64_t mapped = nm_map(caps[1], 0, ring_va, NOMAD_MAP_CACHE_DEFAULT);
    /* The mapping holds its own reference. */
    (void)nomad_cap_destroy(caps[1]);
    if (mapped < 0)
        goto out;
    struct pad_ring ring = {(unsigned char *)(uintptr_t)ring_va, 0};
    if (pad_ring_check(&ring, RING_BYTES) != 0 || ring.capacity != (uint64_t)capacity) {
        nm_unmap(ring_va, RING_BYTES);
        goto out;
    }
    console = (struct console){.door = e->handle, .tail = (const uint64_t *)(uintptr_t)(ring_va + 24)};
    console.last_tail = __atomic_load_n(console.tail, __ATOMIC_RELAXED);
    pad_open_wire(p, ring, (struct pad_wire_io){kick, wait_room, &console});
    rc = 0;
out:
    (void)nomad_ipc_channel_close((uint64_t)reply, NOMAD_CAP_OWNED);
    (void)nomad_cap_destroy_owned((uint64_t)reply);
    return rc;
}

void pad_console_close(struct pad *p) {
    if (p->backend != PAD_BACKEND_WIRE)
        return;
    (void)nomad_ipc_try_send(console.door, NOMAD_CAP_REF, NM_PAD_OP_CLOSE);
}
