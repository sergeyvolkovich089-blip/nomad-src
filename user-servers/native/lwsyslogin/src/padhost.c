#include "padhost.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/padwire.h>
#include <nomad/proto/pad.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RING_VA UINT64_C(0x624000000000)
#define RING_BYTES ((size_t)4096 << NM_PAD_RING_ORDER)
/* Rows one table may keep on the console; the rest are counted. */
#define TABLE_ROWS_MAX 2000
#define BATCH 256

struct lw_padhost {
    uint64_t badge, door, frame;
    uint64_t reply; /* the client's reply lane (a WRITE ref): ROOM_WORD goes here */
    struct pad_ring ring;
    struct pad_reader rd;
    bool opened, closed;
};

struct lw_padhost *lw_padhost_create(uint64_t badge) {
    struct lw_padhost *h = calloc(1, sizeof *h);
    if (!h)
        return nullptr;
    h->badge = badge;
    pad_reader_init(&h->rd, TABLE_ROWS_MAX);
    int64_t door = nomad_ipc_channel_create(16);
    int64_t frame = nm_frame_alloc(NM_PAD_RING_ORDER);
    h->door = door > 0 ? (uint64_t)door : 0;
    h->frame = frame > 0 ? (uint64_t)frame : 0;
    int64_t mapped = (!h->door || !h->frame) ? -1 : nm_map(h->frame, 1, RING_VA, NOMAD_MAP_CACHE_DEFAULT);
    if (mapped < 0) {
        char why[48];
        snprintf(why, sizeof why, "padhost: ch=%d fr=%d map=%d", (int)door, (int)frame, (int)mapped);
        nm_log(why);
        if (h->frame)
            (void)nomad_cap_destroy_owned(h->frame);
        if (h->door)
            (void)nomad_cap_destroy_owned(h->door);
        free(h);
        return nullptr;
    }
    h->ring.base = (unsigned char *)(uintptr_t)RING_VA;
    pad_ring_stamp(&h->ring, RING_BYTES);
    return h;
}

int64_t lw_padhost_sender(const struct lw_padhost *h) {
    return nomad_cap_mint(h->door, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, h->badge);
}

static bool open_client(struct lw_padhost *h, uint64_t reply, uint64_t version) {
    nomad_cap_info_t info;
    if (nomad_cap_info(reply, NOMAD_CAP_REF, &info, sizeof info) < 0 || info.object_type != NOMAD_KOBJ_CHANNEL ||
        !(info.rights_kind & NOMAD_RIGHT_WRITE))
        return false;
    if (version != NM_PAD_VERSION) {
        (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_PAD_E_VERSION);
        return false;
    }
    if (h->opened || h->closed) {
        (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_PAD_E_BUSY);
        return false;
    }
    int64_t ring = nomad_cap_mint(h->frame, NOMAD_CAP_OWNED,
                                  NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    if (ring < 0) {
        (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_PAD_E_NO_MEMORY);
        return false;
    }
    if (nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_PAD_OK) < 0 ||
        nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, reply, NOMAD_CAP_REF, h->ring.capacity, (uint64_t)ring,
                       NOMAD_CAP_REF, 0) < 0) {
        (void)nomad_cap_destroy((uint64_t)ring);
        return false;
    }
    h->opened = true;
    h->reply = reply; /* kept: the room lane */
    return true;
}

/* Tail moved (or the session ended): wake a producer waiting for room. */
static void room(struct lw_padhost *h) {
    if (h->reply && pad_ring_room_claim(&h->ring))
        (void)nomad_ipc_try_send(h->reply, NOMAD_CAP_REF, NM_PAD_ROOM_WORD);
}

void lw_padhost_service(struct lw_padhost *h, struct pad *out) {
    /* A noisy client cannot starve the seat or the renderer. */
    for (unsigned i = 0; i < 16; ++i) {
        uint64_t cap[2] = {0}, badge = 0;
        register uint64_t len __asm__("r10") = 2;
        uint64_t raw;
        __asm__ volatile("syscall"
                         : "=a"(raw), "=d"(badge)
                         : "a"((uint64_t)NOMAD_SYS_IPC_TRY_RECV), "D"(h->door), "S"((uint64_t)NOMAD_CAP_OWNED),
                           "d"((uint64_t)(uintptr_t)cap), "r"(len)
                         : "rcx", "r11", "memory");
        int64_t word = (int64_t)raw;
        if (word < 0)
            break;
        if (badge == h->badge) {
            if (((uint64_t)word & 255) == NM_PAD_OP_OPEN && cap[0] == 1 && open_client(h, cap[1], (uint64_t)word >> 8))
                cap[0] = 0; /* the reply ref is the session's now */
            if (word == (int64_t)NM_PAD_OP_CLOSE && cap[0] == 0)
                h->closed = true;
            /* EVENT_KICK only wakes us: the drain below polls anyway. */
        }
        if (cap[0] == 1)
            (void)nomad_cap_destroy(cap[1]);
    }
    if (h->opened && !h->rd.broken && pad_wire_take(&h->ring, &h->rd, out, BATCH) != 0)
        room(h);
}

const char *lw_padhost_asking(const struct lw_padhost *h, bool *secret) {
    *secret = h->rd.secret;
    return h->opened && h->rd.asking ? h->rd.prompt : nullptr;
}

void lw_padhost_answer(struct lw_padhost *h, struct pad *out, const char *text, size_t len) {
    if (!h->opened || !h->rd.asking)
        return;
    pad_ring_answer(&h->ring, &h->rd, out, text, len);
    if (h->reply)
        (void)nomad_ipc_try_send(h->reply, NOMAD_CAP_REF, NM_PAD_ROOM_WORD);
}

int64_t lw_padhost_watch(struct lw_padhost *h, struct nm_waiter *w, uint64_t bit) {
    return nm_waiter_watch(w, h->door, 1, bit);
}

void lw_padhost_destroy(struct lw_padhost *h, struct pad *out) {
    if (!h)
        return;
    if (h->opened)
        for (unsigned i = 0; i < 64 && pad_wire_take(&h->ring, &h->rd, out, BATCH) > 0; ++i) {}
    if (h->opened && !h->rd.broken)
        pad_reader_finish(&h->ring, &h->rd, out);
    if (h->opened)
        room(h); /* a producer asleep on a full ring sees `closed` */
    if (h->reply)
        (void)nomad_cap_destroy(h->reply);
    /* An answer its program never took. */
    memset_explicit(h->ring.base + NM_PAD_ANSWER_OFFSET, 0, NM_PAD_ANSWER_MAX);
    nm_unmap(RING_VA, RING_BYTES);
    (void)nomad_cap_destroy_owned(h->frame);
    (void)nomad_ipc_channel_close(h->door, NOMAD_CAP_OWNED);
    (void)nomad_cap_destroy_owned(h->door);
    free(h);
}
