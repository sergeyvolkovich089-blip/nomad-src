/* compositor-smoke: holds the compositor's place in the `graphics`
 * profile until the real one is ported (DISPLAY.md §11). It uses the
 * grants of the `compositor` role and nothing else: the master door of
 * srv-display and the owner door of seat0. Every key press moves a
 * square and changes its colour, so a screendump shows both halves work.
 * When another screen takes over (a lost card's successor, the boot
 * framebuffer, a card that got a monitor), it draws the picture again. */
#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/proto/display.h>
#include <nomad/proto/input.h>
#include <stdint.h>
#include <stdio.h>

#define RING_VA UINT64_C(0x5A0000000000)
#define BUF_VA UINT64_C(0x5A1000000000)
#define SEAT_VA UINT64_C(0x5A3000000000)
#define EVENTS_VA UINT64_C(0x5A4000000000)
#define BACKGROUND 0x18202Cu
#define SQUARE 120u
#define WAKE_INPUT 1u
#define WAKE_SCREEN 2u
#define IDLE_MS 1000u

static struct nm_session display;
static struct nm_waiter waiter;
static uint64_t tag = 1, screen_lane;
static uint32_t width, height, format, pitch, buffer, revision;

static int fail(const char *what) {
    char line[96];
    snprintf(line, sizeof line, "compositor-smoke: FAIL %s", what);
    nm_log(line);
    return 1;
}

/* One call; the server's status, or UINT64_MAX without an answer. */
static uint64_t send(uint64_t op, uint64_t a, uint64_t b, uint64_t cap, uint64_t reply[4], uint64_t *got) {
    uint64_t data[4] = {op, tag++, a, b};
    uint64_t caps[4] = {cap, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    const int modes[4] = {0, 0, 0, 0};
    return nm_session_call(&display, data, caps, modes, reply, got) == 0 ? reply[1] : UINT64_MAX;
}

/* One call without a request cap; true when the server answered OK. */
static bool call(uint64_t op, uint64_t a, uint64_t b, uint64_t reply[4], uint64_t *got) {
    return send(op, a, b, NM_VOID_CAP, reply, got) == NM_DISPLAY_OK;
}

static void fill(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t colour) {
    uint32_t *px = (uint32_t *)(uintptr_t)BUF_VA;
    for (uint32_t row = y; row < y + h; row++)
        for (uint32_t col = x; col < x + w; col++)
            px[(uint64_t)row * pitch + col] = colour;
}

static uint64_t present(uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    uint64_t r[4], cap;
    uint64_t damage = (uint64_t)x | (uint64_t)y << 16 | (uint64_t)w << 32 | (uint64_t)h << 48;
    return send(NM_DISPLAY_OP_PRESENT, (uint64_t)buffer | (uint64_t)revision << 32, damage, NM_VOID_CAP, r, &cap);
}

/* The screen changed under a present. EVENT_HOTPLUG says what to do. */
static bool moved(uint64_t status) {
    return status == NM_DISPLAY_E_STALE || status == NM_DISPLAY_E_DEVICE_LOST;
}

static const char *open_door(void) {
    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_DISPLAY_MASTER_BRAND, 0);
    if (nm_waiter_init(&waiter) != 0)
        return "no waiter";
    if (!door || nm_session_open(&display, door->handle, RING_VA) != 0)
        return "no display door";
    uint64_t sender, r[4], cap;
    int64_t lane = nm_wake_lane(&waiter, WAKE_SCREEN, &sender);
    screen_lane = (uint64_t)lane;
    if (lane < 0 || send(NM_DISPLAY_OP_SUBSCRIBE, 0, 0, sender, r, &cap) != NM_DISPLAY_OK)
        return "SUBSCRIBE";
    return nullptr;
}

/* Reads what the screen is now. The buffer stays if it fits, else a new
 * one takes its place. */
static const char *open_screen(void) {
    uint64_t r[4], cap;
    if (!call(NM_DISPLAY_OP_GET_INFO, 0, 0, r, &cap))
        return "GET_INFO";
    uint32_t w = (uint32_t)(r[2] & 0xFFFF), h = (uint32_t)(r[2] >> 16 & 0xFFFF);
    uint32_t f = (uint32_t)(r[2] >> 32 & 0xFF);
    revision = (uint32_t)r[3];
    if (buffer && w == width && h == height && f == format)
        return nullptr;
    if (buffer && !call(NM_DISPLAY_OP_BUF_DESTROY, buffer, 0, r, &cap))
        return "BUF_DESTROY";
    buffer = 0;
    width = w;
    height = h;
    format = f;
    if (!call(NM_DISPLAY_OP_BUF_CREATE, (uint64_t)width | (uint64_t)height << 32, format, r, &cap) ||
        cap == NM_VOID_CAP)
        return "BUF_CREATE";
    buffer = (uint32_t)r[2];
    pitch = (uint32_t)r[3];
    uint32_t pieces = (uint32_t)(r[3] >> 32 & 0xFFFF), order = (uint32_t)(r[3] >> 48 & 0xFF);
    uint64_t stride = UINT64_C(4096) << order;
    for (uint32_t i = 0; i < pieces; i++) {
        if (i != 0 && (!call(NM_DISPLAY_OP_BUF_PIECES, buffer, i, r, &cap) || cap == NM_VOID_CAP))
            return "BUF_PIECES";
        if (nm_map(cap, 0, BUF_VA + i * stride, NOMAD_MAP_CACHE_DEFAULT) < 0)
            return "map";
    }
    return nullptr;
}

static uint32_t square_x(uint32_t step) {
    return step * SQUARE % (width - SQUARE);
}

static uint32_t square_y(void) {
    return (height - SQUARE) / 2;
}

static const uint32_t colours[4] = {0x2DD4BF, 0xF5B83D, 0xE05A5A, 0x6EA8FE};

/* The whole picture, on whatever the screen is now. */
static const char *draw(uint32_t step) {
    const char *why = open_screen();
    if (why)
        return why;
    fill(0, 0, width, height, BACKGROUND);
    fill(square_x(step), square_y(), SQUARE, SQUARE, colours[step % 4]);
    uint64_t status = present(0, 0, width, height);
    return status == NM_DISPLAY_OK || moved(status) ? nullptr : "PRESENT";
}

/* The server has a word for us: another screen gets the picture again. */
static const char *screen_event(uint32_t step) {
    uint64_t r[4], cap;
    if (nm_drain(screen_lane) == 0)
        return nullptr;
    if (!call(NM_DISPLAY_OP_EVENTS, 0, 0, r, &cap))
        return "EVENTS";
    if (!(r[2] & NM_DISPLAY_EVENT_HOTPLUG))
        return nullptr;
    const char *why = draw(step);
    if (!why) {
        char line[96];
        snprintf(line, sizeof line, "compositor-smoke: now %ux%u", width, height);
        nm_log(line);
    }
    return why;
}

int main(void) {
    const char *why = open_door();
    if (!why)
        why = draw(0);
    if (why)
        return fail(why);
    nm_log("compositor-smoke: screen up");

    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_INPUT_ROLE_OWNER, 0);
    static struct nm_seat seat;
    if (!door || nm_seat_subscribe(&seat, door->handle, SEAT_VA, EVENTS_VA) != 0)
        return fail("seat0");
    if (nm_seat_wake(&seat, &waiter, WAKE_INPUT) != 0)
        return fail("no wake lane");
    nm_log("compositor-smoke: seat0 up");

    uint32_t step = 0;
    bool told = false;
    for (;;) {
        struct nm_input_event ev[16];
        size_t n = nm_seat_poll(&seat, ev, 16);
        if (n == 0)
            (void)nm_waiter_wait(&waiter, nm_deadline_ms(IDLE_MS));
        why = screen_event(step);
        if (why)
            return fail(why);
        for (size_t i = 0; i < n; i++) {
            if (ev[i].usage >> 16 != 0x07 || ev[i].value == 0) /* keyboard page, presses */
                continue;
            uint32_t old = square_x(step), x = square_x(++step), y = square_y();
            fill(old, y, SQUARE, SQUARE, BACKGROUND);
            fill(x, y, SQUARE, SQUARE, colours[step % 4]);
            uint64_t status = present(old, y, SQUARE, SQUARE);
            if (status == NM_DISPLAY_OK)
                status = present(x, y, SQUARE, SQUARE);
            if (moved(status))
                break; /* drawn again after the server's word */
            if (status != NM_DISPLAY_OK)
                return fail("PRESENT after a key");
            if (!told)
                nm_log("COMPOSITOR-SMOKE-OK");
            told = true;
        }
    }
}
