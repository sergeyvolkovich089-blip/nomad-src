/* libnomad-c: see <nomad/screen.h>. */
#include <nomad/screen.h>

#include <nomad.h>

struct answer {
    uint64_t status, r0, r1, cap;
};

/* One call; `cap` travels as a moved reference. */
static struct answer call(struct nm_screen *s, uint64_t op, uint64_t a, uint64_t b, uint64_t cap) {
    const uint64_t data[4] = {op, ++s->tag, a, b};
    const uint64_t caps[4] = {cap, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    uint64_t words[4], got = NM_VOID_CAP;
    if (nm_session_call(&s->session, data, caps, nullptr, words, &got) != 0)
        return (struct answer){UINT64_MAX, 0, 0, NM_VOID_CAP};
    return (struct answer){words[1], words[2], words[3], got};
}

static bool subscribe(struct nm_screen *s) {
    if (s->lane)
        (void)nomad_cap_destroy_owned(s->lane);
    s->lane = 0;
    uint64_t sender;
    int64_t lane = nm_wake_lane(s->waiter, s->wake_bit, &sender);
    if (lane < 0)
        return false;
    s->lane = (uint64_t)lane;
    return call(s, NM_DISPLAY_OP_SUBSCRIBE, 0, 0, sender).status == NM_DISPLAY_OK;
}

int nm_screen_open(struct nm_screen *s, uint64_t door, uint64_t ring_va, uint64_t buffer_va, struct nm_waiter *w,
                   uint64_t bit) {
    *s = (struct nm_screen){.waiter = w, .wake_bit = bit, .va = buffer_va};
    if (nm_session_open(&s->session, door, ring_va) != 0)
        return -1;
    s->generation = s->session.generation;
    return subscribe(s) ? 0 : -2;
}

/* The buffer that a newer one replaced; it stays while the output still
 * shows it. */
static void drop_old(struct nm_screen *s) {
    if (s->old && call(s, NM_DISPLAY_OP_BUF_DESTROY, s->old, 0, NM_VOID_CAP).status != NM_DISPLAY_E_BUSY)
        s->old = 0;
}

int nm_screen_look(struct nm_screen *s) {
    struct answer info = call(s, NM_DISPLAY_OP_GET_INFO, 0, 0, NM_VOID_CAP);
    if (info.status != NM_DISPLAY_OK)
        return -1;
    if (s->session.generation != s->generation) {
        /* Another server instance: it knows neither the lane nor the
         * buffers. */
        s->generation = s->session.generation;
        s->buffer = s->old = 0;
        s->pixels = nullptr;
        if (!subscribe(s))
            return -2;
    }
    const uint32_t w = info.r0 & 0xFFFF, h = info.r0 >> 16 & 0xFFFF, format = info.r0 >> 32 & 0xFF;
    s->features = info.r0 >> 40;
    s->revision = (uint32_t)info.r1;
    if (w == 0 || h == 0)
        return 1;
    if (s->buffer && w == s->width && h == s->height && format == s->format)
        return 0;
    if (format != NM_DISPLAY_FORMAT_XRGB8888 && format != NM_DISPLAY_FORMAT_XBGR8888)
        return -3;
    /* The window of the old buffer is free once the server let it go. */
    drop_old(s);
    if (s->old)
        return -4;
    s->old = s->buffer;
    s->buffer = 0;
    s->pixels = nullptr;
    s->window ^= 1;
    const uint64_t va = s->va + s->window * NM_SCREEN_WINDOW;
    struct answer piece = call(s, NM_DISPLAY_OP_BUF_CREATE, w | (uint64_t)h << 32, format, NM_VOID_CAP);
    if (piece.status != NM_DISPLAY_OK)
        return -5;
    const uint32_t made = (uint32_t)piece.r0, pieces = piece.r1 >> 32 & 0xFFFF;
    const uint64_t step = UINT64_C(4096) << (piece.r1 >> 48 & 0xFF);
    s->pitch = (uint32_t)piece.r1;
    bool whole = pieces * step <= NM_SCREEN_WINDOW;
    for (uint32_t i = 0; whole; i++) {
        whole = piece.status == NM_DISPLAY_OK && piece.cap != NM_VOID_CAP &&
                nm_map(piece.cap, 0, va + i * step, NOMAD_MAP_CACHE_DEFAULT) >= 0;
        if (i + 1 == pieces)
            break;
        if (whole)
            piece = call(s, NM_DISPLAY_OP_BUF_PIECES, made, i + 1, NM_VOID_CAP);
    }
    if (!whole) {
        (void)call(s, NM_DISPLAY_OP_BUF_DESTROY, made, 0, NM_VOID_CAP);
        return -6;
    }
    s->buffer = made;
    s->width = w;
    s->height = h;
    s->format = format;
    s->pixels = (uint32_t *)(uintptr_t)va;
    return 0;
}

uint64_t nm_screen_events(struct nm_screen *s) {
    if (!s->lane || nm_drain(s->lane) == 0)
        return 0;
    struct answer events = call(s, NM_DISPLAY_OP_EVENTS, 0, 0, NM_VOID_CAP);
    return events.status == NM_DISPLAY_OK && s->session.generation == s->generation ? events.r0
                                                                                    : NM_DISPLAY_EVENT_HOTPLUG;
}

uint64_t nm_screen_show(struct nm_screen *s, int x, int y, int w, int h) {
    if (!s->buffer)
        return NM_DISPLAY_E_STALE;
    const uint64_t damage = (uint64_t)x | (uint64_t)y << 16 | (uint64_t)w << 32 | (uint64_t)h << 48;
    const uint64_t status =
        call(s, NM_DISPLAY_OP_PRESENT, s->buffer | (uint64_t)s->revision << 32, damage, NM_VOID_CAP).status;
    if (status == NM_DISPLAY_OK)
        drop_old(s);
    return status;
}

uint64_t nm_screen_give(struct nm_screen *s, uint64_t to) {
    return call(s, NM_DISPLAY_OP_SCREEN_GIVE, to, 0, NM_VOID_CAP).status;
}
