#include "padhost.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/padwire.h>
#include <nomad/proto/pad.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    uint64_t va;
    /* pad v2: one pending CHILD, a few pending CHILD_ENDs. */
    bool child_pending;
    uint64_t child_kind, child_reply;
    uint64_t ended[4];
    unsigned ended_n;
    /* pad v3: a few pending CHILD_SHOWs (the word above the opcode). */
    uint64_t shows[4];
    unsigned shows_n;
};

struct lw_padhost *lw_padhost_create(uint64_t badge, uint64_t ring_va) {
    struct lw_padhost *h = calloc(1, sizeof *h);
    if (!h)
        return nullptr;
    h->badge = badge;
    h->va = ring_va;
    pad_reader_init(&h->rd, TABLE_ROWS_MAX);
    int64_t door = nomad_ipc_channel_create(16);
    int64_t frame = nm_frame_alloc(NM_PAD_RING_ORDER);
    h->door = door > 0 ? (uint64_t)door : 0;
    h->frame = frame > 0 ? (uint64_t)frame : 0;
    int64_t mapped = (!h->door || !h->frame) ? -1 : nm_map(h->frame, 1, ring_va, NOMAD_MAP_CACHE_DEFAULT);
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
    h->ring.base = (unsigned char *)(uintptr_t)ring_va;
    pad_ring_stamp(&h->ring, RING_BYTES);
    return h;
}

int64_t lw_padhost_sender(const struct lw_padhost *h) {
    /* MINT: `execve` hands a copy on, and keeps its own if it fails. */
    return nomad_cap_mint(h->door, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER | NOMAD_RIGHT_MINT,
                          h->badge);
}

static bool open_client(struct lw_padhost *h, struct pad *out, uint64_t reply, uint64_t version) {
    nomad_cap_info_t info;
    if (nomad_cap_info(reply, NOMAD_CAP_REF, &info, sizeof info) < 0 || info.object_type != NOMAD_KOBJ_CHANNEL ||
        !(info.rights_kind & NOMAD_RIGHT_WRITE))
        return false;
    if (version == 0 || version > NM_PAD_VERSION) {
        (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_PAD_E_VERSION);
        return false;
    }
    if (h->closed) {
        (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_PAD_E_BUSY);
        return false;
    }
    if (h->opened) {
        /* The program's next image. */
        pad_ring_restart(&h->ring, &h->rd, out, RING_BYTES);
        (void)nomad_cap_destroy(h->reply);
        h->opened = false;
        h->reply = 0;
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
            if (((uint64_t)word & 255) == NM_PAD_OP_OPEN && cap[0] == 1 && open_client(h, out, cap[1], (uint64_t)word >> 8))
                cap[0] = 0; /* the reply ref is the session's now */
            if (word == (int64_t)NM_PAD_OP_CLOSE && cap[0] == 0)
                h->closed = true;
            if (((uint64_t)word & 255) == NM_PAD_OP_CHILD && cap[0] == 1 && h->opened && !h->child_pending) {
                h->child_pending = true;
                h->child_kind = (uint64_t)word >> 8;
                h->child_reply = cap[1];
                cap[0] = 0;
            }
            if (((uint64_t)word & 255) == NM_PAD_OP_CHILD_END && cap[0] == 0 && h->ended_n < 4)
                h->ended[h->ended_n++] = (uint64_t)word >> 8;
            if (((uint64_t)word & 255) == NM_PAD_OP_CHILD_SHOW && cap[0] == 0 && h->shows_n < 4)
                h->shows[h->shows_n++] = (uint64_t)word >> 8;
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

bool lw_padhost_child_request(struct lw_padhost *h, uint64_t *kind, uint64_t *reply, char name[64]) {
    if (!h->child_pending)
        return false;
    h->child_pending = false;
    *kind = h->child_kind;
    *reply = h->child_reply;
    const volatile char *at = (const volatile char *)(h->ring.base + NM_PAD_NAME_OFFSET);
    size_t n = 0;
    for (; n < NM_PAD_NAME_MAX && at[n] >= 0x20 && at[n] < 0x7f; n++)
        name[n] = at[n];
    name[n] = 0;
    return true;
}

void lw_padhost_child_reply(uint64_t reply, int64_t sender, uint64_t badge) {
    nomad_cap_info_t info;
    bool lane = nomad_cap_info(reply, NOMAD_CAP_REF, &info, sizeof info) >= 0 &&
                info.object_type == NOMAD_KOBJ_CHANNEL && (info.rights_kind & NOMAD_RIGHT_WRITE);
    if (lane && sender >= 0) {
        if (nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_PAD_OK) < 0 ||
            nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, reply, NOMAD_CAP_REF, badge, (uint64_t)sender, NOMAD_CAP_REF, 0) < 0)
            (void)nomad_cap_destroy((uint64_t)sender);
    } else {
        if (lane)
            (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_PAD_E_NO_MEMORY);
        if (sender >= 0)
            (void)nomad_cap_destroy((uint64_t)sender);
    }
    (void)nomad_cap_destroy(reply);
}

bool lw_padhost_child_ended(struct lw_padhost *h, uint64_t *badge, int *status) {
    if (h->ended_n == 0)
        return false;
    uint64_t word = h->ended[0];
    memmove(h->ended, h->ended + 1, --h->ended_n * sizeof h->ended[0]);
    *badge = word & 0xFFFFFFFFu;
    *status = (int)((word >> 32) & 0xFF);
    return true;
}

static void bump(struct lw_padhost *h, size_t at) {
    if (!h->opened)
        return;
    __atomic_fetch_add((uint32_t *)(h->ring.base + at), 1, __ATOMIC_RELEASE);
    if (h->reply)
        (void)nomad_ipc_try_send(h->reply, NOMAD_CAP_REF, NM_PAD_ROOM_WORD);
}

void lw_padhost_cancel(struct lw_padhost *h) {
    bump(h, 48);
}

void lw_padhost_suspend(struct lw_padhost *h) {
    bump(h, 52);
}

bool lw_padhost_child_show(struct lw_padhost *h, uint64_t *badge, bool *front) {
    if (h->shows_n == 0)
        return false;
    uint64_t word = h->shows[0];
    memmove(h->shows, h->shows + 1, --h->shows_n * sizeof h->shows[0]);
    *badge = word & 0xFFFFFFFFu;
    *front = (word >> 32) & 1;
    return true;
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
    if (h->child_pending)
        lw_padhost_child_reply(h->child_reply, -1, 0);
    nm_unmap(h->va, RING_BYTES);
    (void)nomad_cap_destroy_owned(h->frame);
    (void)nomad_ipc_channel_close(h->door, NOMAD_CAP_OWNED);
    (void)nomad_cap_destroy_owned(h->door);
    free(h);
}
