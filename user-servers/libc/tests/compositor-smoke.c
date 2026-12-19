/* compositor-smoke: holds the compositor's place in the `graphics`
 * profile until the real one is ported (DISPLAY.md §11). It uses the
 * grants of the `compositor` role and nothing else: the master door of
 * srv-display and the owner door of seat0. Every key press moves a
 * square and changes its colour, so a screendump shows both halves work. */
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
#define IDLE_MS 1000u

static struct nm_session display;
static uint64_t tag = 1;
static uint32_t width, height, pitch, buffer, revision;

static int fail(const char *what) {
    char line[96];
    snprintf(line, sizeof line, "compositor-smoke: FAIL %s", what);
    nm_log(line);
    return 1;
}

/* One call without a request cap; true when the server answered OK. */
static bool call(uint64_t op, uint64_t a, uint64_t b, uint64_t reply[4], uint64_t *got) {
    uint64_t data[4] = {op, tag++, a, b};
    uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    const int modes[4] = {0, 0, 0, 0};
    return nm_session_call(&display, data, caps, modes, reply, got) == 0 && reply[1] == NM_DISPLAY_OK;
}

static void fill(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t colour) {
    uint32_t *px = (uint32_t *)(uintptr_t)BUF_VA;
    for (uint32_t row = y; row < y + h; row++)
        for (uint32_t col = x; col < x + w; col++)
            px[(uint64_t)row * pitch + col] = colour;
}

static bool present(uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    uint64_t r[4], cap;
    uint64_t damage = (uint64_t)x | (uint64_t)y << 16 | (uint64_t)w << 32 | (uint64_t)h << 48;
    return call(NM_DISPLAY_OP_PRESENT, (uint64_t)buffer | (uint64_t)revision << 32, damage, r, &cap);
}

static const char *open_screen(void) {
    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_DISPLAY_MASTER_BRAND, 0);
    if (!door || nm_session_open(&display, door->handle, RING_VA) != 0)
        return "no display door";
    uint64_t r[4], cap;
    if (!call(NM_DISPLAY_OP_GET_INFO, 0, 0, r, &cap))
        return "GET_INFO";
    width = (uint32_t)(r[2] & 0xFFFF);
    height = (uint32_t)(r[2] >> 16 & 0xFFFF);
    revision = (uint32_t)r[3];
    uint32_t format = (uint32_t)(r[2] >> 32 & 0xFF);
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

int main(void) {
    const char *why = open_screen();
    if (why)
        return fail(why);
    uint32_t x = 0, y = (height - SQUARE) / 2, step = 0;
    static const uint32_t colours[4] = {0x2DD4BF, 0xF5B83D, 0xE05A5A, 0x6EA8FE};
    fill(0, 0, width, height, BACKGROUND);
    fill(x, y, SQUARE, SQUARE, colours[0]);
    if (!present(0, 0, width, height))
        return fail("PRESENT");
    nm_log("compositor-smoke: screen up");

    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_INPUT_ROLE_OWNER, 0);
    static struct nm_seat seat;
    static struct nm_waiter waiter;
    if (!door || nm_seat_subscribe(&seat, door->handle, SEAT_VA, EVENTS_VA) != 0)
        return fail("seat0");
    if (nm_waiter_init(&waiter) != 0 || nm_seat_wake(&seat, &waiter, WAKE_INPUT) != 0)
        return fail("no wake lane");
    nm_log("compositor-smoke: seat0 up");

    for (;;) {
        struct nm_input_event ev[16];
        size_t n = nm_seat_poll(&seat, ev, 16);
        if (n == 0)
            (void)nm_waiter_wait(&waiter, nm_deadline_ms(IDLE_MS));
        for (size_t i = 0; i < n; i++) {
            if (ev[i].usage >> 16 != 0x07 || ev[i].value == 0) /* keyboard page, presses */
                continue;
            uint32_t old = x;
            step++;
            x = step * SQUARE % (width - SQUARE);
            fill(old, y, SQUARE, SQUARE, BACKGROUND);
            fill(x, y, SQUARE, SQUARE, colours[step % 4]);
            if (!present(old, y, SQUARE, SQUARE) || !present(x, y, SQUARE, SQUARE))
                return fail("PRESENT after a key");
            if (step == 1)
                nm_log("COMPOSITOR-SMOKE-OK");
        }
    }
}
