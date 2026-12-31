/* display-smoke: a stand-in for the compositor. Takes the master door of
 * srv-display, reads the outputs, draws a test picture into a server
 * buffer and puts it on the screen with an atomic commit. Then come
 * presents that do not wait: the end of one starts the next. On a video
 * card it goes on: another mode, page flips, the life of a shown buffer,
 * the cursor, and then every change of the monitor gets a picture of the
 * new size, and a card that replaces a lost one the old picture.
 * The verdict goes to the log; the picture is for the eye (and QEMU's
 * screendump). */
#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/proto/display.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PAGE 4096u
#define RING_VA UINT64_C(0x5A0000000000)
#define BUF_VA UINT64_C(0x5A1000000000)
#define BUF_STRIDE UINT64_C(0x10000000) /* DISPLAY_BYTES_MAX and some */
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

/* One call without a request cap; true when the server answered OK. */
static bool ask(uint64_t op, uint64_t a, uint64_t b, uint64_t r[4]) {
    uint64_t cap;
    return call(op, a, b, NM_VOID_CAP, r, &cap) == 0 && r[1] == NM_DISPLAY_OK;
}

struct mode {
    uint32_t id, width, height;
};

static uint32_t config;    /* the configuration revision */
static uint64_t topology;  /* OUTPUT_INFO's revision word */
static uint32_t output;    /* the first connected output */
static uint64_t config_frame;

static bool read_config(uint32_t *features) {
    uint64_t r[4];
    if (!ask(NM_DISPLAY_OP_GET_INFO, 0, 0, r))
        return false;
    config = (uint32_t)r[3];
    *features = (uint32_t)(r[2] >> 40);
    return true;
}

/* The first connected output and its number of modes (0: none). */
static uint32_t read_output(void) {
    uint64_t r[4];
    for (uint64_t i = 0; ask(NM_DISPLAY_OP_OUTPUT_INFO, i, 0, r); i++) {
        topology = r[3];
        if (r[2] >> 32 & 1) {
            output = (uint32_t)r[2];
            return (uint32_t)(r[2] >> 40);
        }
    }
    return 0;
}

static bool read_mode(uint32_t index, struct mode *m) {
    uint64_t r[4];
    if (!ask(NM_DISPLAY_OP_MODE_INFO, output, index, r))
        return false;
    *m = (struct mode){(uint32_t)r[2], (uint32_t)(r[2] >> 32), (uint32_t)r[3]};
    return true;
}

/* A buffer mapped in one piece: its id (0: refused), pixels and pitch. */
static uint32_t create(uint32_t width, uint32_t height, uint64_t format, uint32_t **pixels, uint32_t *pitch) {
    static uint64_t next_va = BUF_VA;
    uint64_t r[4], cap;
    uint64_t size = (uint64_t)width | (uint64_t)height << 32;
    int lost = call(NM_DISPLAY_OP_BUF_CREATE, size, format, NM_VOID_CAP, r, &cap);
    if (lost != 0 || r[1] != NM_DISPLAY_OK || cap == NM_VOID_CAP) {
        char line[32];
        snprintf(line, sizeof line, "ds: no buffer: %d, %u", lost, lost ? 0 : (uint32_t)r[1]);
        nm_log(line);
        return 0;
    }
    uint32_t buffer = (uint32_t)r[2];
    *pitch = (uint32_t)r[3];
    uint32_t pieces = (uint32_t)(r[3] >> 32 & 0xFFFF), order = (uint32_t)(r[3] >> 48 & 0xFF);
    uint64_t va = next_va;
    next_va += BUF_STRIDE;
    /* The pieces, mapped back to back. */
    for (uint32_t i = 0; i < pieces; i++) {
        if (i != 0 && (call(NM_DISPLAY_OP_BUF_PIECES, buffer, i, NM_VOID_CAP, r, &cap) != 0 ||
                       r[1] != NM_DISPLAY_OK || cap == NM_VOID_CAP))
            return 0;
        if (nm_map(cap, 0, va + i * ((uint64_t)PAGE << order), NOMAD_MAP_CACHE_DEFAULT) < 0)
            return 0;
    }
    *pixels = (uint32_t *)(uintptr_t)va;
    return buffer;
}

/* A buffer of the mode's size with the picture: a diagonal gradient, a
 * white frame, eight colour bars at `band` quarters of the height. */
static uint32_t picture(const struct mode *m, uint32_t band) {
    uint32_t *px, pitch, buffer = create(m->width, m->height, NM_DISPLAY_FORMAT_XRGB8888, &px, &pitch);
    if (!buffer)
        return 0;
    static const uint32_t bars[8] = {0xFFFFFF, 0xFFFF00, 0x00FFFF, 0x00FF00, 0xFF00FF, 0xFF0000, 0x0000FF, 0x000000};
    uint32_t width = m->width, height = m->height, top = height * band / 4;
    for (uint32_t y = 0; y < height; y++)
        for (uint32_t x = 0; x < width; x++) {
            uint32_t c = (x * 255 / width) << 16 | (y * 255 / height) << 8 | 0x40;
            if (y >= top && y < top + height / 4)
                c = bars[x * 8 / width];
            if (x < 6 || y < 6 || x >= width - 6 || y >= height - 6)
                c = 0xFFFFFF;
            px[(uint64_t)y * pitch + x] = c;
        }
    return buffer;
}

/* ATOMIC_TEST or ATOMIC_COMMIT of one output. */
static uint64_t atomic(uint64_t op, uint32_t mode, uint32_t buffer, uint64_t r[4]) {
    struct nm_display_atomic_frame cfg = {.count = 1};
    cfg.entries[0] = (struct nm_display_atomic_entry){.output = output, .mode = mode, .buffer = buffer};
    memset((void *)(uintptr_t)CFG_VA, 0, PAGE);
    if (nm_display_atomic_frame_encode(&cfg, (uint8_t *)(uintptr_t)CFG_VA, PAGE) == 0)
        return UINT64_MAX;
    int64_t ref = nomad_cap_mint(config_frame, NOMAD_CAP_OWNED,
                                 NOMAD_RIGHT_READ | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    uint64_t cap;
    if (ref < 0 || call(op, topology, config, (uint64_t)ref, r, &cap) != 0)
        return UINT64_MAX;
    return r[1];
}

/* Tests and commits a mode; the new configuration revision is kept. */
static bool commit(const struct mode *m, uint32_t buffer) {
    uint64_t r[4];
    if (atomic(NM_DISPLAY_OP_ATOMIC_TEST, m->id, buffer, r) != NM_DISPLAY_OK ||
        atomic(NM_DISPLAY_OP_ATOMIC_COMMIT, m->id, buffer, r) != NM_DISPLAY_OK)
        return false;
    if (!ask(NM_DISPLAY_OP_ATOMIC_STATUS, r[2], 0, r) || r[2] != NM_DISPLAY_OP_DONE)
        return false;
    config = (uint32_t)r[3];
    return true;
}

static uint64_t destroy(uint32_t buffer) {
    uint64_t r[4] = {0}, cap;
    return call(NM_DISPLAY_OP_BUF_DESTROY, buffer, 0, NM_VOID_CAP, r, &cap) == 0 ? r[1] : UINT64_MAX;
}

static bool flip(uint32_t buffer) {
    uint64_t r[4];
    return ask(NM_DISPLAY_OP_PRESENT_OUTPUT, buffer | (uint64_t)config << 32, (uint64_t)output << 56, r);
}

/* The video card's half: 1024x768, forty flips between two pictures. */
static const char *hardware(uint32_t modes, uint32_t *shown, struct mode *drawn) {
    struct mode m = {0};
    for (uint32_t i = 0; i < modes && m.width != 1024; i++)
        if (!read_mode(i, &m))
            return "MODE_INFO";
    if (m.width != 1024)
        return "no 1024x768";
    uint32_t a = picture(&m, 0), b = picture(&m, 2);
    if (!a || !b || !commit(&m, a))
        return "the second mode";
    if (destroy(*shown) != NM_DISPLAY_OK)
        return "the first mode's buffer is still held";
    if (destroy(a) != NM_DISPLAY_E_BUSY)
        return "a shown buffer was destroyed";
    for (uint32_t i = 1; i <= 40; i++)
        if (!flip(i % 2 ? b : a))
            return "PRESENT_OUTPUT";
    if (destroy(b) != NM_DISPLAY_OK)
        return "the flip kept the old buffer";
    *shown = a;
    *drawn = m;
    return nullptr;
}

static struct nm_waiter waiter;
static uint64_t lane;

static bool subscribe(void) {
    uint64_t sender, r[4], cap;
    int64_t made = nm_waiter_init(&waiter) == 0 ? nm_wake_lane(&waiter, 1, &sender) : -1;
    lane = (uint64_t)made;
    return made >= 0 && call(NM_DISPLAY_OP_SUBSCRIBE, 0, 0, sender, r, &cap) == 0 && r[1] == NM_DISPLAY_OK;
}

/* Sleeps until the server has news (EVENT_* bits). */
static bool next_events(uint64_t deadline, uint64_t *events) {
    uint64_t r[4];
    (void)nm_waiter_wait(&waiter, deadline);
    (void)nm_drain(lane);
    if (!ask(NM_DISPLAY_OP_EVENTS, 0, 0, r))
        return false;
    *events = r[2];
    return true;
}

static uint32_t micros(uint64_t ticks) {
    return (uint32_t)(ticks * 1000000 / (uint64_t)nomad_time_freq());
}

/* Forty presents, `a` and `b` by turns. The word about the end of one
 * starts the next, and nothing else does: a lost word is a failure. */
static const char *queued(uint32_t a, uint32_t b) {
    uint64_t r[4], calls = 0, ends = 0, whole = (uint64_t)nomad_time_now(), worst = 0;
    for (uint32_t i = 1; i <= 40; i++) {
        uint32_t buffer = i % 2 ? b : a;
        uint64_t start = (uint64_t)nomad_time_now();
        if (!ask(NM_DISPLAY_OP_PRESENT_QUEUE, buffer | (uint64_t)config << 32, (uint64_t)output << 56, r))
            return "PRESENT_QUEUE";
        calls += (uint64_t)nomad_time_now() - start;
        uint64_t number = r[2], events = 0, deadline = nm_deadline_ms(5000);
        while (!(events & NM_DISPLAY_EVENT_PRESENT)) {
            if ((uint64_t)nomad_time_now() >= deadline)
                return "no word about a present";
            if (!next_events(deadline, &events))
                return "EVENTS";
        }
        /* The outcome is above the number: equal words mean OK. */
        if (!ask(NM_DISPLAY_OP_PRESENT_STATE, output, 0, r) || r[2] != number || r[3] < start)
            return "PRESENT_STATE";
        ends += r[3] - start;
        uint64_t cycle = (uint64_t)nomad_time_now() - start;
        worst = cycle > worst ? cycle : worst;
    }
    char line[96];
    whole = (uint64_t)nomad_time_now() - whole;
    snprintf(line, sizeof line, "ds: queue %uus, end %uus", micros(calls / 40), micros(ends / 40));
    nm_log(line);
    snprintf(line, sizeof line, "ds: cycle %uus, worst %uus", micros(whole / 40), micros(worst));
    nm_log(line);
    return nullptr;
}

static uint64_t set_cursor(uint32_t buffer, uint32_t x, uint32_t y) {
    uint64_t r[4] = {0}, cap;
    uint64_t image = buffer | (uint64_t)output << 32 | UINT64_C(4) << 40 | UINT64_C(2) << 48;
    return call(NM_DISPLAY_OP_CURSOR_SET, image, x | (uint64_t)y << 32, NM_VOID_CAP, r, &cap) == 0 ? r[1] : UINT64_MAX;
}

/* An arrow with the hot spot at (4, 2): shown, moved, taken off, freed,
 * and shown again for the eye. */
static const char *cursor(void) {
    uint32_t *px, pitch, arrow = create(64, 64, NM_DISPLAY_FORMAT_ARGB8888, &px, &pitch);
    if (!arrow || pitch != 64)
        return "a cursor image";
    for (uint32_t y = 2; y < 42; y++)
        for (uint32_t x = 4; x <= 4 + (y - 2) * 2 / 3; x++) {
            bool edge = x < 6 || y >= 40 || x + 1 >= 4 + (y - 2) * 2 / 3;
            px[y * pitch + x] = edge ? 0xFF000000 : 0xFFFF8000;
        }
    if (set_cursor(arrow, 100, 100) != NM_DISPLAY_OK)
        return "CURSOR_SET";
    uint64_t r[4], start = (uint64_t)nomad_time_now();
    for (uint64_t i = 1; i <= 200; i++)
        if (!ask(NM_DISPLAY_OP_CURSOR_MOVE, output, (100 + i) | (100 + i) << 32, r))
            return "CURSOR_MOVE";
    char line[96];
    snprintf(line, sizeof line, "ds: cursor move %uus", micros(((uint64_t)nomad_time_now() - start) / 200));
    nm_log(line);
    if (destroy(arrow) != NM_DISPLAY_E_BUSY)
        return "a shown cursor was destroyed";
    if (set_cursor(0, 0, 0) != NM_DISPLAY_OK || set_cursor(arrow, 400, 300) != NM_DISPLAY_OK)
        return "off and on again";
    return nullptr;
}

int main(void) {
    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_DISPLAY_MASTER_BRAND, 0);
    if (!door || nm_session_open(&s, door->handle, RING_VA) != 0)
        return fail("no door");
    int64_t frame = nm_frame_alloc(0);
    if (frame < 0 || nm_map((uint64_t)frame, 1, CFG_VA, NOMAD_MAP_CACHE_DEFAULT) < 0)
        return fail("config frame");
    config_frame = (uint64_t)frame;

    uint32_t features, modes;
    struct mode m;
    if (!read_config(&features) || (modes = read_output()) == 0 || !read_mode(0, &m))
        return fail("no output");
    char line[96];
    snprintf(line, sizeof line, "display-smoke: output %ux%u, %u modes", m.width, m.height, modes);
    nm_log(line);
    uint32_t shown = picture(&m, 1);
    struct mode drawn = m;
    if (!shown || !commit(&m, shown))
        return fail("commit");
    nm_log("DISPLAY-SMOKE-OK");
    if (!subscribe())
        return fail("SUBSCRIBE");
    uint32_t second = picture(&m, 3);
    const char *why = second ? queued(shown, second) : "the second picture";
    if (why)
        return fail(why);
    if (destroy(second) != NM_DISPLAY_OK)
        return fail("the queued present kept its buffer");
    nm_log("DISPLAY-QUEUE-OK");
    if (features & NM_DISPLAY_FEATURE_HARDWARE) {
        why = hardware(modes, &shown, &drawn);
        if (why)
            return fail(why);
        nm_log("DISPLAY-MODES-OK");
    }
    if (features & NM_DISPLAY_FEATURE_CURSOR) {
        why = cursor();
        if (why)
            return fail(why);
        nm_log("DISPLAY-CURSOR-OK");
    }
    /* Stay up so the picture stays mapped and on the screen. No timeout:
     * only the card's interrupt gets a word into the lane. */
    /* A change before the subscription woke nobody. */
    if (read_output() == 0)
        return fail("OUTPUT_INFO");
    for (;;) {
        uint64_t events;
        if (!next_events(NM_WAIT_FOREVER, &events))
            return fail("EVENTS");
        if (events & NM_DISPLAY_EVENT_DEVICE_LOST)
            nm_log("ds: the card is lost");
        if (!(events & NM_DISPLAY_EVENT_HOTPLUG))
            continue;
        /* Another monitor, or another card: everything is read again.
         * What fails here fails because it changed once more, and that
         * change has its own word. */
        if (!read_config(&features) || read_output() == 0 || !read_mode(0, &m))
            continue;
        bool fits = m.width == drawn.width && m.height == drawn.height;
        uint32_t next = fits ? shown : picture(&m, 1);
        if (!next)
            return fail("a picture for the changed monitor");
        if (!commit(&m, next)) {
            nm_log("ds: commit refused");
            if (!fits && destroy(next) != NM_DISPLAY_OK)
                return fail("a buffer never shown");
            continue;
        }
        if (!fits && destroy(shown) != NM_DISPLAY_OK)
            return fail("the picture of the old monitor");
        shown = next;
        drawn = m;
        snprintf(line, sizeof line, "ds: %s %ux%u", fits ? "again" : "monitor now", m.width, m.height);
        nm_log(line);
    }
}
