/* display-smoke: a stand-in for the compositor. Takes the master door of
 * srv-display, reads the output, draws a test picture into a server
 * buffer and puts it on the screen with an atomic commit. The verdict
 * goes to the log; the picture is for the eye (and QEMU's screendump). */
#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/proto/display.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PAGE 4096u
#define RING_VA UINT64_C(0x5A0000000000)
#define BUF_VA UINT64_C(0x5A1000000000)
#define CFG_VA UINT64_C(0x5A2000000000)

static struct nm_session s;
static uint64_t tag = 1;

static int call(uint64_t op, uint64_t a, uint64_t b, uint64_t cap, uint64_t reply[4], uint64_t *got) {
    uint64_t data[4] = {op, tag++, a, b};
    uint64_t caps[4] = {cap, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    const int modes[4] = {0, 0, 0, 0};
    return nm_session_call(&s, data, caps, modes, reply, got);
}

static int fail(const char *what) {
    char line[96];
    snprintf(line, sizeof line, "display-smoke: FAIL %s", what);
    nm_log(line);
    return 1;
}

int main(void) {
    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_DISPLAY_MASTER_BRAND, 0);
    if (!door || nm_session_open(&s, door->handle, RING_VA) != 0)
        return fail("no door");
    uint64_t r[4], cap;

    if (call(NM_DISPLAY_OP_GET_INFO, 0, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK)
        return fail("GET_INFO");
    uint32_t width = (uint32_t)(r[2] & 0xFFFF), height = (uint32_t)(r[2] >> 16 & 0xFFFF);
    uint64_t revision = r[3];
    char line[96];
    snprintf(line, sizeof line, "display-smoke: output %ux%u", width, height);
    nm_log(line);

    if (call(NM_DISPLAY_OP_OUTPUT_INFO, 0, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK)
        return fail("OUTPUT_INFO");
    uint32_t output = (uint32_t)r[2];
    uint64_t topo = r[3];
    if (call(NM_DISPLAY_OP_MODE_INFO, output, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK)
        return fail("MODE_INFO");
    uint32_t mode = (uint32_t)r[2];

    /* The buffer: pieces, mapped back to back. */
    uint64_t size = (uint64_t)width | (uint64_t)height << 32;
    if (call(NM_DISPLAY_OP_BUF_CREATE, size, NM_DISPLAY_FORMAT_XRGB8888, NM_VOID_CAP, r, &cap) != 0 ||
        r[1] != NM_DISPLAY_OK || cap == NM_VOID_CAP)
        return fail("BUF_CREATE");
    uint32_t buffer = (uint32_t)r[2];
    uint32_t pitch = (uint32_t)(r[3] & 0xFFFFFFFFu);
    uint32_t pieces = (uint32_t)(r[3] >> 32 & 0xFFFF), order = (uint32_t)(r[3] >> 48 & 0xFF);
    uint64_t stride = (uint64_t)PAGE << order;
    if (nm_map(cap, 0, BUF_VA, NOMAD_MAP_CACHE_DEFAULT) < 0)
        return fail("map piece 0");
    for (uint32_t i = 1; i < pieces; i++) {
        if (call(NM_DISPLAY_OP_BUF_PIECES, buffer, i, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK ||
            cap == NM_VOID_CAP || nm_map(cap, 0, BUF_VA + i * stride, NOMAD_MAP_CACHE_DEFAULT) < 0)
            return fail("piece");
    }

    /* The picture: a diagonal gradient, a white frame, eight colour bars. */
    uint32_t *px = (uint32_t *)(uintptr_t)BUF_VA;
    static const uint32_t bars[8] = {0xFFFFFF, 0xFFFF00, 0x00FFFF, 0x00FF00, 0xFF00FF, 0xFF0000, 0x0000FF, 0x000000};
    for (uint32_t y = 0; y < height; y++)
        for (uint32_t x = 0; x < width; x++) {
            uint32_t c = (x * 255 / width) << 16 | (y * 255 / height) << 8 | 0x40;
            if (y > height / 3 && y < height / 3 + height / 4)
                c = bars[x * 8 / width];
            if (x < 6 || y < 6 || x >= width - 6 || y >= height - 6)
                c = 0xFFFFFF;
            px[(uint64_t)y * pitch + x] = c;
        }

    /* The configuration frame: one output, its mode, the buffer. */
    int64_t frame = nm_frame_alloc(0);
    if (frame < 0 || nm_map((uint64_t)frame, 1, CFG_VA, NOMAD_MAP_CACHE_DEFAULT) < 0)
        return fail("config frame");
    struct nm_display_atomic_frame cfg = {.count = 1};
    cfg.entries[0] = (struct nm_display_atomic_entry){.output = output, .mode = mode, .buffer = buffer};
    memset((void *)(uintptr_t)CFG_VA, 0, PAGE);
    if (nm_display_atomic_frame_encode(&cfg, (uint8_t *)(uintptr_t)CFG_VA, PAGE) == 0)
        return fail("encode");
    int64_t ref = nomad_cap_mint((uint64_t)frame, NOMAD_CAP_OWNED,
                                 NOMAD_RIGHT_READ | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    if (ref < 0)
        return fail("mint");
    uint64_t rev_word = topo;
    if (call(NM_DISPLAY_OP_ATOMIC_TEST, rev_word, revision & 0xFFFFFFFFu, (uint64_t)ref, r, &cap) != 0 ||
        r[1] != NM_DISPLAY_OK) {
        snprintf(line, sizeof line, "ATOMIC_TEST status=%llu", (unsigned long long)r[1]);
        return fail(line);
    }
    ref = nomad_cap_mint((uint64_t)frame, NOMAD_CAP_OWNED,
                         NOMAD_RIGHT_READ | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    if (ref < 0 || call(NM_DISPLAY_OP_ATOMIC_COMMIT, rev_word, revision & 0xFFFFFFFFu, (uint64_t)ref, r, &cap) != 0 ||
        r[1] != NM_DISPLAY_OK) {
        snprintf(line, sizeof line, "ATOMIC_COMMIT status=%llu", (unsigned long long)r[1]);
        return fail(line);
    }
    uint64_t op = r[2];
    if (call(NM_DISPLAY_OP_ATOMIC_STATUS, op, 0, NM_VOID_CAP, r, &cap) != 0 || r[1] != NM_DISPLAY_OK ||
        r[2] != NM_DISPLAY_OP_DONE)
        return fail("ATOMIC_STATUS");
    nm_log("DISPLAY-SMOKE-OK");
    /* Stay up so the picture stays mapped and on the screen. */
    for (;;)
        nm_sleep_ms(1000);
}
