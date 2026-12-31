/* Host tests for libgfx, libpad, lwsyslogin core and nsh core. */
#include <nomad/gfx.h>
#include <nomad/pad.h>
#include <nomad/padwire.h>
#include <nomad/proto/pad.h>

#include "../../lib/libconsole/src/keymap.h"
#include "../../sbin/desklogin/src/font.h"
#include "../../sbin/desklogin/src/view.h"
#include "../../sbin/lwsyslogin/src/login.h"
#include "../../lib/libconsole/src/panel.h"
#include "../../lib/libconsole/src/term.h"
#include "../../bin/nsh/src/nsh.h"

#include <limits.h>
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

#define CHECK_STR(got, want)                                                                            \
    do {                                                                                                \
        checks++;                                                                                       \
        if (strcmp((got), (want)) != 0) {                                                               \
            failures++;                                                                                 \
            fprintf(stderr, "%s:%d: got\n---\n%s\n---\nwant\n---\n%s\n---\n", __FILE__, __LINE__, (got), \
                    (want));                                                                            \
        }                                                                                               \
    } while (0)

/* A sink collecting into a string. */
struct buf {
    char s[8192];
    size_t n;
};

static void buf_write(void *ctx, const char *s, size_t n) {
    struct buf *b = ctx;
    if (b->n + n >= sizeof b->s)
        n = sizeof b->s - 1 - b->n;
    memcpy(b->s + b->n, s, n);
    b->n += n;
    b->s[b->n] = 0;
}

static struct pad_sink sink_of(struct buf *b) {
    b->n = 0;
    b->s[0] = 0;
    return (struct pad_sink){buf_write, b};
}

/* --- libgfx ---------------------------------------------------------- */

static void test_gfx(void) {
    uint32_t px[16 * 20];
    struct gfx_surface s = {px, 16, 16, 20, GFX_FMT_XRGB8888};
    gfx_fill(&s, (struct gfx_rect){-5, -5, 100, 100}, 0x112233);
    CHECK(px[0] == 0x112233 && px[16 * 20 - 1] == 0x112233);

    struct gfx_surface b = s;
    b.format = GFX_FMT_XBGR8888;
    CHECK(gfx_pixel(&b, 0x112233) == 0x332211);

    gfx_fill(&s, (struct gfx_rect){0, 0, 16, 20}, 0);
    gfx_frame(&s, (struct gfx_rect){2, 2, 6, 6}, 1, 0xFFFFFF);
    CHECK(px[2 * 16 + 2] == 0xFFFFFF && px[7 * 16 + 7] == 0xFFFFFF);
    CHECK(px[4 * 16 + 4] == 0); /* inside stays */
    CHECK(px[8 * 16 + 8] == 0);

    /* Text: 'A' and 'Я' exist, an emoji falls back to '?'. */
    CHECK(gfx_glyph('A') != nullptr);
    CHECK(gfx_glyph(0x042F) != nullptr);
    CHECK(gfx_glyph(0x1F600) == nullptr);
    const char *t = "Я";
    const char *p = t;
    CHECK(gfx_utf8_next(&p, t + strlen(t)) == 0x042F && p == t + 2);
    const char bad[] = {(char)0xD0, 'x'};
    p = bad;
    CHECK(gfx_utf8_next(&p, bad + 2) == 0xFFFD && p == bad + 1);
    CHECK(gfx_utf8_cells("Привет", strlen("Привет")) == 6);

    gfx_fill(&s, (struct gfx_rect){0, 0, 16, 20}, 0);
    CHECK(gfx_text(&s, 0, 0, "AB", 2, 0xFFFFFF, GFX_TRANSPARENT, 16) == 16);
    CHECK(gfx_text(&s, 0, 0, "ABC", 3, 0xFFFFFF, GFX_TRANSPARENT, 16) == 16);

    /* C8: a glyph that starts inside the region is drawn (cut at
     * max_x); one that would start at or past it stops the line. */
    gfx_fill(&s, (struct gfx_rect){0, 0, 16, 20}, 0);
    CHECK(gfx_text(&s, 0, 0, "ABC", 3, 0xFFFFFF, GFX_TRANSPARENT, 12) == 16); /* B cut, C never starts */
    bool inside = false, beyond = false;
    for (int yy = 0; yy < 16; yy++)
        for (int xx = 8; xx < 16; xx++) {
            if (xx < 12 && px[yy * 16 + xx] != 0)
                inside = true; /* B's start is inside the region */
            if (xx >= 12 && px[yy * 16 + xx] != 0)
                beyond = true; /* nothing past the boundary */
        }
    CHECK(inside);
    CHECK(!beyond);

    /* C7: boundary rects stay inside long arithmetic - no int
     * overflow (UBSan traps the old r.x + r.w - thick here). */
    gfx_fill(&s, (struct gfx_rect){0, 0, 16, 20}, 0);
    gfx_frame(&s, (struct gfx_rect){INT_MAX - 8, 2, 100, 100}, 1, 0xFFFFFF);
    gfx_frame(&s, (struct gfx_rect){INT_MAX - 4, 2, 6, 6}, 1 << 20, 0xFFFFFF);
    gfx_frame(&s, (struct gfx_rect){2, INT_MAX - 8, 6, 100}, 1, 0xFFFFFF);
    CHECK(px[0] == 0 && px[16 * 20 - 1] == 0); /* all clipped away, no UB */
}

/* --- libpad ---------------------------------------------------------- */

static void test_pad_text(void) {
    struct buf b;
    struct pad p;
    pad_open_text(&p, sink_of(&b));
    pad_text(&p, PAD_ERROR, "a\x1b[31mb %d", 7); /* no control bytes pass */
    CHECK_STR(b.s, "a [31mb 7\n");

    pad_open_text(&p, sink_of(&b));
    CHECK(pad_table_begin(&p, 3, (const char *[]){"NAME", "SIZE", "TYPE"}) == 0);
    pad_table_align(&p, 1, PAD_RIGHT);
    pad_table_row(&p, (const char *[]){"boot.cfg", "512", "file"});
    pad_table_row(&p, (const char *[]){"дом", "4096", "dir"});
    CHECK(pad_table_begin(&p, 1, (const char *[]){"X"}) == -1); /* one at a time */
    CHECK(pad_table_end(&p) == 0);
    CHECK(pad_close(&p) == 0);
    CHECK_STR(b.s, "NAME      SIZE  TYPE\n"
                   "--------------------\n"
                   "boot.cfg   512  file\n"
                   "дом       4096  dir\n");

    pad_open_text(&p, sink_of(&b));
    CHECK(pad_table_begin(&p, 0, nullptr) == -1);
    CHECK(pad_table_begin(&p, PAD_MAX_COLS + 1, nullptr) == -1);
    CHECK(pad_table_end(&p) == -1);
}

/* --- libpad: the wire ring --------------------------------------------- */

struct wire_test {
    struct pad_ring ring;  /* the producer's view */
    struct pad_ring cring; /* the consumer's view of the same memory */
    struct pad_reader rd;
    struct pad out;        /* the consumer replays into plain text */
    int kicks, waits;
};

static void wt_kick(void *ctx) {
    ((struct wire_test *)ctx)->kicks++;
}

/* The ring is full: the "console" drains it, as its loop would. */
static bool wt_wait(void *ctx, uint64_t stalled_tail) {
    struct wire_test *w = ctx;
    w->waits++;
    (void)stalled_tail;
    return pad_wire_take(&w->cring, &w->rd, &w->out, 1000) >= 0;
}

static unsigned char *wt_open(struct wire_test *w, struct pad *p, size_t frame, struct buf *b, long max_rows) {
    unsigned char *mem = calloc(1, frame);
    *w = (struct wire_test){.ring = {mem, 0}};
    pad_ring_stamp(&w->ring, frame);
    w->cring = w->ring;
    struct pad_ring check = {mem, 0};
    CHECK(pad_ring_check(&check, frame) == 0 && check.capacity == frame - NM_PAD_DATA_OFFSET);
    pad_reader_init(&w->rd, max_rows);
    pad_open_text(&w->out, sink_of(b));
    pad_open_wire(p, w->ring, (struct pad_wire_io){.kick = wt_kick, .wait = wt_wait, .ctx = w});
    return mem;
}

/* C3: a drain that lands between the record's failure and the wait
 * is seen at once - the wait compares the tail against the stalled
 * position it was handed, never a tail re-read at entry. */
struct room_race {
    struct pad_ring ring;  /* the producer's view */
    struct pad_ring cring; /* the consumer's view */
    struct pad_reader rd;
    struct pad out;
    int drains;
};

static bool race_wait(void *ctx, uint64_t stalled_tail) {
    struct room_race *t = ctx;
    if (t->drains++ == 0)
        /* The racing drain: the console consumed everything before the
         * producer ever looked at the tail. */
        CHECK(pad_wire_take(&t->cring, &t->rd, &t->out, 1000) >= 0);
    /* wait_room's own check, verbatim: room for the stalled write. */
    CHECK(pad_ring_want_room(&t->cring) != stalled_tail);
    return true;
}

static void test_pad_wire(void) {
    struct buf b;
    struct wire_test w;
    struct pad p;
    unsigned char *mem = wt_open(&w, &p, NM_PAD_DATA_OFFSET + 8192, &b, 100);
    pad_text(&p, PAD_STRONG, "hello %d", 7);
    CHECK(w.kicks == 1);
    pad_text(&p, PAD_ERROR, "line\x1b[2"); /* control bytes never cross */
    CHECK(w.kicks == 1); /* kick_pending still set: one wake is enough */
    pad_table_begin(&p, 2, (const char *[]){"NAME", "SIZE"});
    pad_table_align(&p, 1, PAD_RIGHT);
    pad_table_row(&p, (const char *[]){"a", "1"});
    pad_table_row(&p, (const char *[]){"bbb", "22"});
    pad_table_end(&p);
    CHECK(pad_close(&p) == 0);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 6);
    CHECK_STR(b.s, "hello 7\nline [2\nNAME  SIZE\n----------\na        1\nbbb     22\n");
    pad_text(&p, PAD_NORMAL, "again");
    CHECK(w.kicks == 2); /* the take cleared kick_pending */
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 1);

    /* Many records lap the 8 KiB ring: SKIPs at the end, waits when full. */
    sink_of(&b);
    char want[8192] = "", line[64];
    for (int i = 0; i < 300; i++) {
        pad_text(&p, PAD_NORMAL, "record number %03d with some padding text", i);
        if (i >= 200) {
            snprintf(line, sizeof line, "record number %03d with some padding text\n", i);
            strcat(want, line);
        }
        if (i == 199) {
            CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) >= 0);
            sink_of(&b);
        }
    }
    CHECK(w.waits > 0);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) >= 0);
    CHECK_STR(b.s, want);
    CHECK(pad_close(&p) == 0);

    /* A long line travels as fragments on UTF-8 boundaries: the whole
     * line comes through (U6 - head and grep keep their long rows).
     * 2500 two-byte characters: 2044 in the first record (4088 bytes,
     * an even cut lands between characters), the rest in the second. */
    sink_of(&b);
    char *big = malloc(5001);
    for (int i = 0; i < 2500; i++)
        memcpy(big + 2 * i, "Ж", 2);
    big[5000] = 0;
    pad_text(&p, PAD_NORMAL, "%s", big);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 2);
    CHECK(b.n == 5000 + 2); /* every byte, plus each fragment row's newline */
    CHECK(memcmp(b.s, big, 4088) == 0); /* the first fragment, whole */
    CHECK(b.s[4088] == '\n'); /* the first row broke exactly at the payload cap */
    CHECK(memcmp(b.s + 4089, big + 4088, 5000 - 4088) == 0); /* the second fragment */
    CHECK(b.s[5001] == '\n' && b.n == 5002);
    free(big);

    /* The provider's row cap: rows past it are counted, not kept. */
    sink_of(&b);
    w.rd.max_rows = 2;
    pad_table_begin(&p, 1, (const char *[]){"N"});
    for (int i = 0; i < 5; i++)
        pad_table_row(&p, (const char *[]){"x"});
    pad_table_end(&p);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 7);
    CHECK_STR(b.s, "N\n-\nx\nx\n(3 more rows not shown)\n");
    w.rd.max_rows = 100;

    /* A table left open at the end shows as far as it got. */
    sink_of(&b);
    bool kick;
    unsigned char hdr[] = {0, 'H', 0};
    CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_TABLE, 1, hdr, sizeof hdr, &kick) == PAD_PUT_OK);
    CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_ROW, 1, "r", 2, &kick) == PAD_PUT_OK);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 2);
    pad_reader_finish(&w.cring, &w.rd, &w.out);
    CHECK_STR(b.s, "H\n-\nr\n");
    /* ...and the closed ring drops output quietly. */
    pad_text(&p, PAD_NORMAL, "lost");
    CHECK(p.closed && pad_close(&p) == 0);
    free(mem);

    /* The program's next image: what the first one left is shown, its
     * question goes, and the ring is new. */
    mem = wt_open(&w, &p, NM_PAD_DATA_OFFSET + 4096, &b, 100);
    pad_text(&p, PAD_NORMAL, "before");
    CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_ASK, NM_PAD_ASK_SECRET, "who? ", 5, &kick) == PAD_PUT_OK);
    CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_TEXT, 0, "last", 4, &kick) == PAD_PUT_OK);
    pad_ring_restart(&w.cring, &w.rd, &w.out, NM_PAD_DATA_OFFSET + 4096);
    CHECK_STR(b.s, "before\nlast\n");
    CHECK(!w.rd.asking && !w.rd.secret && !w.rd.broken && w.rd.max_rows > 0);
    struct pad_ring next = {.base = w.cring.base};
    CHECK(pad_ring_check(&next, NM_PAD_DATA_OFFSET + 4096) == 0);
    sink_of(&b);
    CHECK(pad_ring_put(&next, NM_PAD_KIND_TEXT, 0, "after", 5, &kick) == PAD_PUT_OK && kick);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 1);
    CHECK_STR(b.s, "after\n");
    free(mem);

    /* Malformed records end the session. */
    struct {
        unsigned kind, arg;
        const char *payload;
        size_t len;
    } bad[] = {
        {NM_PAD_KIND_ROW, 1, "x", 2},         /* a row without a table */
        {NM_PAD_KIND_END, 0, nullptr, 0},     /* an end without a table */
        {NM_PAD_KIND_TABLE, 2, "\0\0a", 4},   /* one cell for two columns */
        {NM_PAD_KIND_TABLE, 17, "", 0},       /* too many columns */
        {NM_PAD_KIND_TABLE, 1, "\0a", 2},     /* an unterminated cell */
        {99, 0, "", 0},                        /* an unknown kind */
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        mem = wt_open(&w, &p, NM_PAD_DATA_OFFSET + 8192, &b, 100);
        CHECK(pad_ring_put(&w.ring, bad[i].kind, bad[i].arg, bad[i].payload, bad[i].len, &kick) == PAD_PUT_OK);
        CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == -1);
        CHECK(w.rd.broken);
        CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_TEXT, 0, "x", 1, &kick) == PAD_PUT_CLOSED);
        free(mem);
    }
    /* Hostile header words: a head past the capacity, a huge length. */
    mem = wt_open(&w, &p, NM_PAD_DATA_OFFSET + 8192, &b, 100);
    uint64_t head = 1 << 20;
    memcpy(mem + 16, &head, 8);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == -1);
    free(mem);
    mem = wt_open(&w, &p, NM_PAD_DATA_OFFSET + 8192, &b, 100);
    unsigned char rec[8] = {0xFF, 0xFF, 0, 0, NM_PAD_KIND_TEXT, 0, 0, 0};
    memcpy(mem + NM_PAD_DATA_OFFSET, rec, 8);
    head = 8;
    memcpy(mem + 16, &head, 8);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == -1);
    free(mem);
    /* C1: a tail that lands the record header across the ring's end is
     * refused by geometry, before any byte of the header is read (the
     * cursor is client-writable shared memory; under ASan the old code
     * read past the frame here). */
    mem = wt_open(&w, &p, NM_PAD_DATA_OFFSET + 8192, &b, 100);
    head = 8192 + 8;
    uint64_t tail = 8192 - 4; /* pos = cap-4: the 8-byte header wraps */
    memcpy(mem + 16, &head, 8);
    memcpy(mem + 24, &tail, 8);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == -1);
    CHECK(w.rd.broken);
    CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_TEXT, 0, "x", 1, &kick) == PAD_PUT_CLOSED);
    free(mem);

    /* C3: the small ring fills; the first wait performs the racing
     * drain and still sees the room at once - exactly one wait, the
     * record lands, nothing is lost to a stall. */
    {
        struct room_race race;
        struct pad prace;
        unsigned char *memr = calloc(1, NM_PAD_DATA_OFFSET + NM_PAD_RECORD_MAX);
        race = (struct room_race){.ring = {memr, 0}, .cring = {memr, 0}};
        pad_ring_stamp(&race.ring, NM_PAD_DATA_OFFSET + NM_PAD_RECORD_MAX);
        race.cring = race.ring;
        pad_reader_init(&race.rd, 100);
        pad_open_text(&race.out, sink_of(&b));
        pad_open_wire(&prace, race.ring, (struct pad_wire_io){.wait = race_wait, .ctx = &race});
        for (int i = 0; i < 120; i++)
            pad_text(&prace, PAD_NORMAL, "filler line %03d fills the small ring", i);
        CHECK(race.drains == 1);
        CHECK(!prace.error);
        CHECK(pad_wire_take(&race.cring, &race.rd, &race.out, 1000) >= 0);
        CHECK(prace.error == 0 && pad_close(&prace) == 0);
        free(memr);
    }
}

/* KIND_ASK: the question, the answer through the header page, nothing
 * of a secret left behind or shown. */
static void test_pad_ask(void) {
    struct wire_test w;
    struct pad p;
    struct buf b;
    bool kick;
    char got[16];
    unsigned char *mem = wt_open(&w, &p, 65536, &b, 100);
    CHECK(pad_ring_take_answer(&w.ring, got, sizeof got) == -1);
    pad_text(&p, PAD_NORMAL, "before");
    CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_ASK, NM_PAD_ASK_SECRET, "pass\x1bword: ", 11, &kick) == PAD_PUT_OK);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 2);
    CHECK(w.rd.asking && w.rd.secret);
    CHECK_STR(w.rd.prompt, "pass word: ");
    pad_ring_answer(&w.cring, &w.rd, &w.out, "s3cret", 6);
    CHECK(!w.rd.asking);
    CHECK(pad_ring_take_answer(&w.ring, got, sizeof got) == 6);
    CHECK_STR(got, "s3cret");
    for (size_t i = 0; i < NM_PAD_ANSWER_MAX; i++)
        CHECK(mem[NM_PAD_ANSWER_OFFSET + i] == 0);
    CHECK(pad_ring_take_answer(&w.ring, got, sizeof got) == -1);
    CHECK_STR(b.s, "before\n"); /* neither the question nor the answer */

    /* A visible line joins the transcript; no answer is told apart from
     * an empty one; a line past the buffer is none. */
    CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_ASK, NM_PAD_ASK_LINE, "name: ", 6, &kick) == PAD_PUT_OK);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 1 && !w.rd.secret);
    pad_ring_answer(&w.cring, &w.rd, &w.out, "anna", 4);
    CHECK_STR(b.s, "before\nname: anna\n");
    CHECK(pad_ring_take_answer(&w.ring, got, sizeof got) == 4);
    const struct { const char *text; size_t len; int want; } cases[] = {
        {nullptr, 0, -2}, {"", 0, 0}, {"0123456789abcdef", 16, -2}};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        CHECK(pad_ring_put(&w.ring, NM_PAD_KIND_ASK, NM_PAD_ASK_SECRET, "", 0, &kick) == PAD_PUT_OK);
        CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == 1);
        pad_ring_answer(&w.cring, &w.rd, &w.out, cases[i].text, cases[i].len);
        CHECK(pad_ring_take_answer(&w.ring, got, sizeof got) == cases[i].want);
    }
    /* A second question before the answer is malformed. */
    (void)pad_ring_put(&w.ring, NM_PAD_KIND_ASK, 0, "a", 1, &kick);
    (void)pad_ring_put(&w.ring, NM_PAD_KIND_ASK, 0, "b", 1, &kick);
    CHECK(pad_wire_take(&w.cring, &w.rd, &w.out, 1000) == -1 && !w.rd.asking);
    free(mem);
}

static void test_pad_draw(void) {
    enum { W = 200, H = 100 };
    static uint32_t px[W * H];
    struct gfx_surface s = {px, W, W, H, GFX_FMT_XRGB8888};
    struct pad_table t = {0};
    char *cells[] = {"A", "B", "cc", "d"};
    t.cols = 2, t.rows = 2, t.cells = cells;
    gfx_fill(&s, (struct gfx_rect){0, 0, W, H}, 0);
    int h = pad_draw_table(&s, 0, 0, W, &t, &pad_palette_default);
    CHECK(h == 2 * (16 + 4 + 1) + 1);
    CHECK(px[0] == pad_palette_default.rule);                    /* the frame's corner */
    CHECK(px[(h - 1) * W] == pad_palette_default.rule);          /* the bottom line */
    CHECK(px[3 * W + 1] != 0);                                   /* header filled */
    /* Too narrow: shrinks, stays within max_w. */
    gfx_fill(&s, (struct gfx_rect){0, 0, W, H}, 0);
    char *wide[] = {"0123456789012345678901234567890123456789", "x"};
    struct pad_table t2 = {.cols = 2, .rows = 1, .cells = wide};
    pad_draw_table(&s, 0, 0, 120, &t2, &pad_palette_default);
    for (int x = 121; x < W; x++)
        CHECK(px[5 * W + x] == 0);

    /* C6: minimum widths that overrun max_w leave the table cut at the
     * boundary - frame, background and text never touch a pixel past
     * x + max_w, and the frame is still drawn. */
    gfx_fill(&s, (struct gfx_rect){0, 0, W, H}, 0);
    static char one[16][2];
    static char *narrow_cells[16];
    for (int c = 0; c < 16; c++) {
        one[c][0] = (char)('a' + c);
        narrow_cells[c] = one[c];
    }
    struct pad_table t3 = {.cols = 16, .rows = 1, .cells = narrow_cells};
    CHECK(pad_draw_table(&s, 0, 0, 60, &t3, &pad_palette_default) > 0);
    CHECK(px[0] == pad_palette_default.rule); /* the frame's corner, inside */
    for (int yy = 0; yy < H; yy++)
        for (int xx = 60; xx < W; xx++)
            CHECK(px[yy * W + xx] == 0); /* nothing past the boundary */
}

/* --- lwsyslogin ------------------------------------------------------ */

static enum lw_action type(struct lw_login *l, const char *s) {
    enum lw_action a = LW_NONE;
    const char *p = s, *end = s + strlen(s);
    while (p < end)
        a = lw_login_key(l, LW_KEY_CHAR, gfx_utf8_next(&p, end));
    return a;
}

static void test_login(void) {
    char stamp[32];
    lw_format_stamp(stamp, sizeof stamp, &(struct lw_clock){2026, 8, 12, 5, 27});
    CHECK_STR(stamp, "12.8.2026 5.27");
    lw_format_stamp(stamp, sizeof stamp, &(struct lw_clock){2026, 12, 1, 14, 5});
    CHECK_STR(stamp, "1.12.2026 14.05");

    struct lw_login l;
    lw_login_init(&l);
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_NONE); /* empty login */
    CHECK(lw_login_key(&l, LW_KEY_CHAR, ' ') == LW_NONE);
    CHECK(lw_login_key(&l, LW_KEY_CHAR, 0x1B) == LW_NONE);
    CHECK(type(&l, "serж") == LW_ECHO);
    CHECK_STR(l.login, "serж");
    CHECK(lw_login_key(&l, LW_KEY_BACKSPACE, 0) == LW_REDRAW);
    CHECK_STR(l.login, "ser");
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_REDRAW && l.field == LW_FIELD_PASSWORD);
    CHECK(type(&l, "p w") == LW_NONE); /* no echo, spaces allowed */
    CHECK_STR(l.pass, "p w");
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_SUBMIT && l.field == LW_FIELD_BUSY);
    CHECK(lw_login_key(&l, LW_KEY_CHAR, 'x') == LW_NONE); /* busy */
    lw_login_wipe(&l);
    CHECK(l.pass_len == 0 && l.pass[0] == 0 && l.pass[1] == 0 && l.pass[2] == 0);
    lw_login_result(&l, false);
    CHECK(l.field == LW_FIELD_LOGIN && l.login_len == 0 && l.failures == 1);
    CHECK_STR(l.msg, "login incorrect");
    type(&l, "a"); /* typing clears the message */
    CHECK(l.msg[0] == 0);

    /* Backspace on an empty password returns to the login. */
    lw_login_key(&l, LW_KEY_ENTER, 0);
    CHECK(lw_login_key(&l, LW_KEY_BACKSPACE, 0) == LW_REDRAW && l.field == LW_FIELD_LOGIN);
    /* Escape starts over and wipes. */
    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "secret");
    CHECK(lw_login_key(&l, LW_KEY_ESCAPE, 0) == LW_REDRAW);
    CHECK(l.login_len == 0 && l.pass_len == 0 && l.pass[0] == 0 && l.field == LW_FIELD_LOGIN);
    lw_login_result(&l, true);
    CHECK(l.failures == 0 && l.msg[0] == 0);

    /* The server wants a new password: typed twice, never echoed. */
    lw_login_init(&l);
    type(&l, "anna");
    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "old one");
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_SUBMIT);
    lw_login_ask_new(&l, "choose a new password");
    CHECK(l.field == LW_FIELD_NEW && l.change);
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_NONE); /* empty */
    CHECK(type(&l, "new onex") == LW_NONE);
    CHECK(lw_login_key(&l, LW_KEY_BACKSPACE, 0) == LW_NONE);
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_REDRAW && l.field == LW_FIELD_REPEAT);
    type(&l, "other");
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_REDRAW && l.field == LW_FIELD_NEW);
    CHECK(l.msg[0] != 0 && l.fresh_len == 0 && l.fresh[0] == 0 && l.again[0] == 0);
    type(&l, "new one");
    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "new one");
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_CHANGE && l.field == LW_FIELD_BUSY);
    CHECK_STR(l.login, "anna");
    CHECK_STR(l.pass, "old one");
    CHECK_STR(l.fresh, "new one");
    lw_login_wipe(&l);
    CHECK(l.pass[0] == 0 && l.fresh[0] == 0 && l.again[0] == 0 && !l.change);
    lw_login_ask_new(&l, "");
    type(&l, "x");
    CHECK(lw_login_key(&l, LW_KEY_ESCAPE, 0) == LW_REDRAW && l.field == LW_FIELD_LOGIN && !l.change);
    CHECK(l.fresh[0] == 0);

    /* The first account: a proper name, and its password twice. */
    lw_login_first(&l);
    CHECK(type(&l, "7") == LW_NONE && type(&l, "-") == LW_NONE && type(&l, "О") == LW_NONE);
    CHECK(type(&l, "Olena") == LW_ECHO);
    CHECK(type(&l, " ") == LW_NONE && type(&l, "é") == LW_NONE && type(&l, "_7-") == LW_ECHO);
    CHECK_STR(l.login, "olena_7-");
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_REDRAW && l.field == LW_FIELD_NEW);
    type(&l, "x");
    CHECK(lw_login_key(&l, LW_KEY_BACKSPACE, 0) == LW_NONE && l.field == LW_FIELD_NEW);
    CHECK(lw_login_key(&l, LW_KEY_BACKSPACE, 0) == LW_REDRAW && l.field == LW_FIELD_LOGIN);
    CHECK(type(&l, "aaaaaaaaaaaa") == LW_NONE && l.login_len == LW_NAME_MAX);
    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "long enough");
    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "long enough");
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_CHANGE && l.pass_len == 0);
    CHECK_STR(l.fresh, "long enough");
    lw_login_ask_new(&l, "refused");
    CHECK(lw_login_key(&l, LW_KEY_ESCAPE, 0) == LW_REDRAW && l.field == LW_FIELD_LOGIN);
    CHECK(l.first && l.login_len == 0 && l.fresh[0] == 0);

    /* Login length cap. */
    lw_login_init(&l);
    for (int i = 0; i < LW_LOGIN_MAX + 10; i++)
        lw_login_key(&l, LW_KEY_CHAR, 'x');
    CHECK(l.login_len == LW_LOGIN_MAX);
}

static void test_login_plain(void) {
    struct buf b;
    struct pad_sink out = sink_of(&b);
    lw_plain_banner(&out, &(struct lw_clock){2026, 8, 12, 5, 27});
    CHECK_STR(b.s, "--------------------------------------\n"
                   "12.8.2026 5.27 NOMAD Low Level user IO\n"
                   "--------------------------------------\n\n");

    out = sink_of(&b);
    struct lw_login l;
    lw_login_init(&l);
    lw_plain_prompt(&out, &l);
    const char *keys = "ab\bc\npw\n";
    for (const char *k = keys; *k; k++) {
        enum lw_key key = *k == '\n' ? LW_KEY_ENTER : *k == '\b' ? LW_KEY_BACKSPACE : LW_KEY_CHAR;
        lw_login_key(&l, key, (uint32_t)*k);
        lw_plain_react(&out, &l);
    }
    CHECK_STR(b.s, "login: ab\b \bc\npassword: \n");
    lw_login_wipe(&l);
    lw_login_result(&l, false);
    out = sink_of(&b);
    lw_plain_prompt(&out, &l);
    CHECK_STR(b.s, "login incorrect\n\nlogin: ");
}

static void test_login_screen(void) {
    enum { W = 320, H = 200 };
    static uint32_t px[W * H];
    struct gfx_surface s = {px, W, W, H, GFX_FMT_XRGB8888};
    struct lw_login l;
    lw_login_init(&l);
    type(&l, "sergey");
    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "hunter2");
    lw_draw_screen(&s, &l, &(struct lw_clock){2026, 8, 12, 5, 27});
    CHECK(px[8 * W + 8] == 0xFFFFFF);         /* header panel */
    CHECK(px[(8 + 4) * W + W - 9] == 0x3C8C5A); /* its shadow on the right */
    CHECK(px[(H - 9) * W + 20] == 0x3C8C5A);  /* login panel's shadow below */
    CHECK(px[(H - 14) * W + 9] == 0xFFFFFF);  /* login panel */
    CHECK(px[100 * W + 160] == 0);            /* black field */
    /* No echo: nothing of the password is drawn in its field. */
    struct lw_login empty = l;
    empty.pass_len = 0;
    memset(empty.pass, 0, sizeof empty.pass);
    static uint32_t px2[W * H];
    struct gfx_surface s2 = {px2, W, W, H, GFX_FMT_XRGB8888};
    lw_draw_screen(&s2, &empty, &(struct lw_clock){2026, 8, 12, 5, 27});
    CHECK(memcmp(px, px2, sizeof px) == 0);
}

/* --- liblogon and desklogin ------------------------------------------ */

static void test_login_given(void) {
    struct lw_login l;
    lw_login_for(&l, "anna");
    CHECK(l.fixed && l.field == LW_FIELD_PASSWORD && l.login_len == 4);
    CHECK(lw_login_key(&l, LW_KEY_BACKSPACE, 0) == LW_NONE && l.field == LW_FIELD_PASSWORD);
    type(&l, "wrong");
    CHECK(lw_login_key(&l, LW_KEY_ENTER, 0) == LW_SUBMIT);
    lw_login_again(&l, "no");
    CHECK(l.field == LW_FIELD_PASSWORD && l.pass[0] == 0 && l.failures == 1);
    CHECK_STR(l.login, "anna");
    CHECK_STR(l.msg, "no");
    type(&l, "x");
    CHECK(lw_login_key(&l, LW_KEY_ESCAPE, 0) == LW_CANCEL && l.pass[0] == 0 && l.msg[0] == 0);
    CHECK_STR(l.login, "anna");
    /* Half way through a new password as well. */
    lw_login_ask_new(&l, "");
    type(&l, "x");
    CHECK(lw_login_key(&l, LW_KEY_ESCAPE, 0) == LW_CANCEL && !l.change && l.fresh[0] == 0);
    CHECK(l.field == LW_FIELD_PASSWORD);

    struct lw_clock c;
    lw_clock_at(&c, 1798288331); /* 2026-12-26 12:32:11 UTC */
    CHECK(c.year == 2026 && c.mon == 12 && c.day == 26 && c.hour == 12 && c.min == 32);
    lw_clock_at(&c, 951782400); /* 2000-02-29 */
    CHECK(c.year == 2000 && c.mon == 2 && c.day == 29 && c.hour == 0);
    lw_clock_at(&c, -5);
    CHECK(c.year == 1970 && c.mon == 1 && c.day == 1);
}

static struct nm_users_user_edit edit_of(const char *name, const char *display, uint32_t rights, uint32_t flags) {
    struct nm_users_user_edit e = {.rights = rights, .flags = flags};
    memcpy(e.name, name, strlen(name));
    memcpy(e.display, display, strlen(display));
    return e;
}

static void test_desklogin_ask(void) {
    enum : uint64_t { ADD = NM_USERS_PROPOSE_ADD << 32, UPDATE = NM_USERS_PROPOSE_UPDATE << 32 };
    struct dl_ask a;
    struct nm_users_user_edit e = edit_of("olena", "Олена", 0, 0);
    CHECK(dl_ask_tell(&a, ADD, &e, nullptr));
    CHECK_STR(a.title, "Add olena");
    CHECK_STR(a.lines[0], "Full name: Олена");
    CHECK_STR(a.lines[1], "Not an administrator");
    CHECK_STR(a.lines[2], "Has files, the network, timers,");
    CHECK_STR(a.lines[3], "    its own password, the list of devices,");
    CHECK_STR(a.lines[4], "    the desktop, the list of programs");
    CHECK(a.count == 5);
    /* What the program filled in beside it is told as well. */
    memcpy(e.keymap, "ua", 2);
    e.rights = NM_USERS_RIGHT_FS | NM_USERS_RIGHT_USERS;
    CHECK(dl_ask_tell(&a, ADD, &e, nullptr) && a.count == 4);
    CHECK_STR(a.lines[1], "Keyboard: ua");
    CHECK_STR(a.lines[2], "An administrator");
    CHECK_STR(a.lines[3], "Has files");
    e.uid = 7;
    CHECK(!dl_ask_tell(&a, ADD, &e, nullptr));

    struct nm_users_user_info now = {.uid = 1001, .rights = 239, .flags = NM_USERS_FLAG_LOCKED_OUT};
    memcpy(now.name, "olena", 5);
    e = edit_of("someone", "", 239 & ~2u, 0);
    CHECK(dl_ask_tell(&a, UPDATE | NM_USERS_FIELD_RIGHTS, &e, &now) && a.count == 1);
    CHECK_STR(a.title, "Change olena"); /* the account's name, not the program's word */
    CHECK_STR(a.lines[0], "Loses the network");
    e.rights = 255 | NM_USERS_RIGHT_USERS;
    e.flags = NM_USERS_FLAG_LOCKED;
    CHECK(dl_ask_tell(&a, UPDATE | NM_USERS_FIELD_RIGHTS | NM_USERS_FIELD_FLAGS | NM_USERS_FIELD_DISPLAY, &e, &now));
    CHECK_STR(a.lines[0], "Full name: none");
    CHECK_STR(a.lines[1], "Becomes an administrator");
    CHECK_STR(a.lines[2], "Gets whole disks");
    CHECK_STR(a.lines[3], "Is locked: nobody can log in");
    CHECK_STR(a.lines[4], "May try to log in again at once");
    CHECK(a.count == 5);
    e.rights = 239;
    CHECK(dl_ask_tell(&a, UPDATE | NM_USERS_FIELD_RIGHTS, &e, &now) && a.count == 1);
    CHECK_STR(a.lines[0], "Nothing would change.");
    /* What it has no words for is not confirmed. */
    e.rights = 239 | 1u << 20;
    CHECK(!dl_ask_tell(&a, UPDATE | NM_USERS_FIELD_RIGHTS, &e, &now));
    e.flags = 1u << 9;
    CHECK(!dl_ask_tell(&a, UPDATE | NM_USERS_FIELD_FLAGS, &e, &now));
    CHECK(!dl_ask_tell(&a, UPDATE | NM_USERS_FIELD_GID, &e, &now) && !dl_ask_tell(&a, UPDATE | 1u << 12, &e, &now));
    CHECK(!dl_ask_tell(&a, UPDATE, &e, nullptr) && !dl_ask_tell(&a, ADD, &e, &now) && !dl_ask_tell(&a, 0, &e, &now));
    CHECK(!dl_ask_tell(&a, 5ull << 32, &e, &now) && !dl_ask_tell(&a, UINT64_MAX, &e, &now));

    /* A long name is cut between letters and says so. */
    char longest[64] = {0};
    for (int i = 0; i < 31; i++)
        memcpy(longest + 2 * i, "ї", 2);
    e = edit_of("", longest, 0, 0);
    CHECK(dl_ask_tell(&a, UPDATE | NM_USERS_FIELD_DISPLAY, &e, &now) && a.count == 1);
    CHECK(strstr(a.lines[0], "їїї") && strlen(a.lines[0]) < DL_ASK_LINE);
    memset(e.avatar, 'x', sizeof e.avatar - 1);
    CHECK(dl_ask_tell(&a, UPDATE | NM_USERS_FIELD_AVATAR, &e, &now) && strstr(a.lines[0], "xxx\u2026"));

    CHECK(dl_ask_tell(&a, NM_USERS_PROPOSE_REMOVE << 32, &e, &now) && a.count == 2);
    CHECK_STR(a.title, "Remove olena");
    CHECK(dl_ask_tell(&a, NM_USERS_PROPOSE_PASSWORD << 32, &e, &now) && a.count == 0);
    CHECK_STR(a.title, "New password for olena");
}

static void test_desklogin_view(void) {
    enum { W = 1024, H = 768 };
    static uint32_t px[W * H], other[W * H];
    struct gfx_surface s = {px, W, W, H, GFX_FMT_XRGB8888}, t = {other, W, W, H, GFX_FMT_XRGB8888};
    struct lw_login l;
    lw_login_init(&l);
    type(&l, "sergey");
    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "hunter2");
    struct dl_view v = {.page = DL_LOGIN, .form = &l, .clock = {2026, 12, 26, 12, 32}};
    struct gfx_rect all = dl_draw(&s, &v, DL_ALL);
    CHECK(all.x == 0 && all.y == 0 && all.w == W && all.h == H);
    /* Only that something is typed shows, not how much. */
    lw_login_key(&l, LW_KEY_CHAR, '3');
    dl_draw(&t, &v, DL_ALL);
    CHECK(memcmp(px, other, sizeof px) == 0);
    /* A part drawn over the whole changes nothing outside its rectangle,
     * and the whole again gives the same picture. */
    lw_login_again(&l, "refused");
    struct gfx_rect card = dl_draw(&s, &v, DL_CARD);
    CHECK(card.w > 0 && card.w < W && card.h > 0 && card.h < H);
    /* The menu's panel is another: over it the form's would not do. */
    struct gfx_rect where = dl_card(&s, &v);
    CHECK(memcmp(&where, &card, sizeof card) == 0);
    v.page = DL_MENU;
    where = dl_card(&s, &v);
    CHECK(where.h > card.h);
    v.page = DL_LOGIN;
    bool outside = false, within = false;
    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++)
            if (px[y * W + x] != other[y * W + x]) {
                bool in = x >= card.x && x < card.x + card.w && y >= card.y && y < card.y + card.h;
                *(in ? &within : &outside) = true;
            }
    CHECK(within && !outside);
    dl_draw(&t, &v, DL_ALL);
    CHECK(memcmp(px, other, sizeof px) == 0);
    /* Every page fits every screen, however small. */
    v.user = "sergey";
    v.line = "Logging off";
    struct dl_ask ask;
    struct nm_users_user_edit olena = edit_of("olena", "Олена", 0, 0);
    CHECK(dl_ask_tell(&ask, NM_USERS_PROPOSE_ADD << 32, &olena, nullptr));
    v.ask = &ask;
    for (int page = DL_LOGIN; page <= DL_WAIT; page++)
        for (int w = 40; w <= W; w += 328) {
            struct gfx_surface small = {px, (size_t)w, w, w / 2, GFX_FMT_XBGR8888};
            v.page = (enum dl_page)page;
            v.chosen = DL_LOGOFF;
            for (int part = DL_ALL; part <= DL_TIME; part++) {
                struct gfx_rect r = dl_draw(&small, &v, (enum dl_part)part);
                CHECK(r.x >= 0 && r.y >= 0 && r.x + r.w <= w && r.y + r.h <= w / 2);
            }
        }
    const struct dl_font *f = dl_font(DL_TEXT, false);
    CHECK(dl_text_width(f, "ab", 2) == dl_text_width(f, "a", 1) + dl_text_width(f, "b", 1));
    CHECK(dl_text_width(f, "\u0436", 2) > 0 && dl_text_width(f, "\u4e00", 3) == dl_text_width(f, "?", 1));
}

/* --- nsh ------------------------------------------------------------- */

static void test_nsh_parse(void) {
    char buf[256];
    struct nsh_pipeline pl;
    const char *p = "ld  //x 'a b' \"c\\\"d\" e\\ f | where size>1 ; next # tail";
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_OK);
    CHECK(pl.stages == 2 && pl.cmd[0].argc == 5 && pl.cmd[1].argc == 2);
    CHECK_STR(pl.cmd[0].argv[1], "//x");
    CHECK_STR(pl.cmd[0].argv[2], "a b");
    CHECK_STR(pl.cmd[0].argv[3], "c\"d");
    CHECK_STR(pl.cmd[0].argv[4], "e f");
    CHECK(pl.cmd[0].argv[5] == nullptr);
    CHECK_STR(pl.cmd[1].argv[1], "size>1");
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_OK);
    CHECK(pl.stages == 1 && pl.cmd[0].argc == 1);
    CHECK_STR(pl.cmd[0].argv[0], "next");
    CHECK(*p == 0);

    p = "'' x";
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_OK && pl.cmd[0].argc == 2);
    CHECK_STR(pl.cmd[0].argv[0], "");

    p = "a 'open ; b";
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_QUOTE && *p == 0);
    p = "a | | b; c";
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_EMPTY_STAGE);
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_OK);
    CHECK_STR(pl.cmd[0].argv[0], "c");
    p = "a |";
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_EMPTY_STAGE);
    p = "| a";
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_EMPTY_STAGE);
    char tiny[4];
    p = "abcdef";
    CHECK(nsh_parse(&p, nullptr, tiny, sizeof tiny, &pl) == NSH_PARSE_TOO_LONG);
    p = "  ;  ";
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_OK && pl.stages == 0);
    /* '&' ends a statement that runs as a job. */
    p = "make all & ls; x 'a&b'";
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_OK && pl.background && pl.cmd[0].argc == 2);
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_OK && !pl.background);
    CHECK_STR(pl.cmd[0].argv[0], "ls");
    CHECK(nsh_parse(&p, nullptr, buf, sizeof buf, &pl) == NSH_PARSE_OK && !pl.background);
    CHECK_STR(pl.cmd[0].argv[1], "a&b");

    /* ~ is the home, at the start of a word and out of quotes alone. */
    p = "cpt a~ ~ ~/sdk '~' \\~/x ~olena";
    CHECK(nsh_parse(&p, "/home/me", buf, sizeof buf, &pl) == NSH_PARSE_OK && pl.cmd[0].argc == 7);
    CHECK_STR(pl.cmd[0].argv[1], "a~");
    CHECK_STR(pl.cmd[0].argv[2], "/home/me");
    CHECK_STR(pl.cmd[0].argv[3], "/home/me/sdk");
    CHECK_STR(pl.cmd[0].argv[4], "~");
    CHECK_STR(pl.cmd[0].argv[5], "~/x");
    CHECK_STR(pl.cmd[0].argv[6], "~olena");
    p = "wd ~/abc";
    CHECK(nsh_parse(&p, "/home/me", tiny, sizeof tiny, &pl) == NSH_PARSE_TOO_LONG);
}

static void test_nsh_path(void) {
    char out[32];
    CHECK(nsh_path_join("/", "a/b", out, sizeof out) == 0);
    CHECK_STR(out, "/a/b");
    CHECK(nsh_path_join("/a/b", "../c/./d//", out, sizeof out) == 0);
    CHECK_STR(out, "/a/c/d");
    CHECK(nsh_path_join("/a", "../../..", out, sizeof out) == 0);
    CHECK_STR(out, "/");
    CHECK(nsh_path_join("/a/b", "/x", out, sizeof out) == 0);
    CHECK_STR(out, "/x");
    char small[4];
    CHECK(nsh_path_join("/", "abcdef", small, sizeof small) == -1);
}

struct fake_exec {
    int calls;
    char last[64];
};

static int fake_run(void *ctx, struct nsh *sh, const struct nsh_pipeline *p) {
    (void)sh;
    struct fake_exec *f = ctx;
    if (strcmp(p->cmd[0].argv[0], "missing") == 0)
        return -1;
    f->calls++;
    snprintf(f->last, sizeof f->last, "%s/%d", p->cmd[0].argv[0], p->stages);
    return 3;
}

static bool fake_is_dir(void *ctx, const char *path) {
    (void)ctx;
    return strcmp(path, "/file") != 0;
}

static void test_nsh_run(void) {
    struct buf b;
    struct pad out;
    pad_open_text(&out, sink_of(&b));
    struct fake_exec f = {0};
    struct nsh sh;
    nsh_init(&sh, &out, (struct nsh_ops){.run = fake_run, .is_dir = fake_is_dir, .ctx = &f});

    CHECK(nsh_line(&sh, "args one 'two three'") == 0);
    CHECK_STR(b.s, "one\ntwo three\n");

    pad_open_text(&out, sink_of(&b));
    nsh_line(&sh, "wd /a/b; wd ..; wd");
    CHECK_STR(b.s, "/a\n");
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "wd /file") == 1);
    CHECK_STR(sh.wd, "/a");

    CHECK(nsh_line(&sh, "ld | catf") == 3 && f.calls == 1);
    CHECK_STR(f.last, "ld/2");
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "missing x") == 127);
    CHECK_STR(b.s, "nsh: missing: not found\n");
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "ld | wd") == 2);
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "args 'x") == 2);
    CHECK_STR(b.s, "nsh: unterminated quote\n");

    pad_open_text(&out, sink_of(&b));
    nsh_line(&sh, "help");
    CHECK(strstr(b.s, "COMMAND") == b.s && strstr(b.s, "wd ") != nullptr);

    CHECK(nsh_line(&sh, "exit; args never") == 0 && sh.exit_requested);
}

/* The search list: files that "exist" for the fake. */
static bool fake_is_file(void *ctx, const char *path) {
    (void)ctx;
    return !strcmp(path, "/system/binaries/ld") || !strcmp(path, "/games/nethack/nethack") ||
           !strcmp(path, "/home/me/bin/ld");
}

static void test_nsh_search(void) {
    struct buf b;
    struct pad out;
    pad_open_text(&out, sink_of(&b));
    struct nsh sh;
    nsh_init(&sh, &out, (struct nsh_ops){.is_dir = fake_is_dir, .is_file = fake_is_file});
    char p[NSH_PATH_MAX], env[256];

    /* The default list, a bare name, a path word, a miss. */
    nsh_line(&sh, "path");
    CHECK_STR(b.s, "/system/binaries\n");
    CHECK(nsh_resolve(&sh, "ld", p, sizeof p) == 0);
    CHECK_STR(p, "/system/binaries/ld");
    CHECK(nsh_resolve(&sh, "nethack", p, sizeof p) == -1);
    CHECK(nsh_resolve(&sh, "./x/y", p, sizeof p) == 0);
    CHECK_STR(p, "/x/y");
    CHECK(nsh_resolve(&sh, "", p, sizeof p) == -1);

    /* add: relative to wd, no duplicates; the env word follows. */
    nsh_line(&sh, "wd /games; path add nethack /system/binaries");
    CHECK(sh.path_n == 2);
    CHECK(nsh_resolve(&sh, "nethack", p, sizeof p) == 0);
    CHECK_STR(p, "/games/nethack/nethack");
    CHECK(nsh_path_env(&sh, env, sizeof env) == 0);
    CHECK_STR(env, "PATH=/system/binaries:/games/nethack");
    CHECK(nsh_path_env(&sh, env, 12) == -1);

    /* first: the earlier directory wins. */
    nsh_line(&sh, "path first /home/me/bin");
    CHECK(nsh_resolve(&sh, "ld", p, sizeof p) == 0);
    CHECK_STR(p, "/home/me/bin/ld");
    nsh_line(&sh, "path first /system/binaries");
    CHECK_STR(sh.path[0], "/system/binaries");
    CHECK(sh.path_n == 3);

    /* del, and its refusal; refusals of add. */
    CHECK(nsh_line(&sh, "path del /home/me/bin") == 0 && sh.path_n == 2);
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "path del /nowhere") == 1);
    CHECK_STR(b.s, "path: /nowhere: not in the list\n");
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "path add /file") == 1);
    CHECK_STR(b.s, "path: /file: not a directory\n");
    /* try: what is not there is not worth a word. */
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "path try /file /home/me/bin") == 0);
    CHECK_STR(b.s, "");
    CHECK(sh.path_n == 3);
    nsh_line(&sh, "path del /home/me/bin");
    CHECK(nsh_line(&sh, "path frob /x") == 2);
    CHECK(nsh_line(&sh, "path add") == 2);

    /* set: all-or-nothing, and empty clears. */
    CHECK(nsh_line(&sh, "path set /a /file") == 1 && sh.path_n == 2);
    CHECK(nsh_line(&sh, "path set /a /b /a") == 0 && sh.path_n == 2);
    CHECK_STR(sh.path[1], "/b");
    CHECK(nsh_line(&sh, "path set") == 0 && sh.path_n == 0);
    CHECK(nsh_resolve(&sh, "ld", p, sizeof p) == -1);
    CHECK(nsh_path_env(&sh, env, sizeof env) == 0);
    CHECK_STR(env, "PATH=");

    /* The list's bound. */
    CHECK(nsh_line(&sh, "path add /1 /2 /3 /4 /5 /6 /7 /8") == 0);
    CHECK(nsh_line(&sh, "path add /9") == 1 && sh.path_n == NSH_PATH_DIRS);
}

/* source's fake reader: two scripts, one that nests itself. */
static long fake_read_text(void *ctx, const char *path, char *buf, size_t n) {
    (void)ctx;
    const char *text = nullptr;
    if (!strcmp(path, "/system/configs/session.nsh"))
        text = "# system\npath set /system/binaries /games/nethack\nenv LANG=C EDITOR=ed\n";
    else if (!strcmp(path, "/home/me/session.nsh"))
        text = "env EDITOR=vi; exit; env NEVER=1\n";
    else if (!strcmp(path, "/loop"))
        text = "source /loop\n";
    if (!text)
        return -1;
    size_t len = strlen(text);
    if (len >= n)
        len = n - 1;
    memcpy(buf, text, len);
    return (long)len;
}

static void test_nsh_env(void) {
    struct buf b;
    struct pad out;
    pad_open_text(&out, sink_of(&b));
    static struct nsh sh;
    nsh_init(&sh, &out, (struct nsh_ops){.is_dir = fake_is_dir, .read_text = fake_read_text});

    /* The login order: system, then the user's; exit ends a script only. */
    CHECK(nsh_source(&sh, "/system/configs/session.nsh", true) == 0);
    CHECK(nsh_source(&sh, "/home/me/session.nsh", true) == 0);
    CHECK(!sh.exit_requested);
    CHECK(nsh_source(&sh, "/home/nobody/session.nsh", true) == 0);
    CHECK(sh.path_n == 2);
    CHECK_STR(nsh_env_get(&sh, "LANG"), "C");
    CHECK_STR(nsh_env_get(&sh, "EDITOR"), "vi");
    CHECK(nsh_env_get(&sh, "NEVER") == nullptr);
    CHECK(sh.env_n == 2);
    CHECK_STR(sh.env[1], "EDITOR=vi");

    /* env: list, set, del and the refusals. */
    pad_open_text(&out, sink_of(&b));
    nsh_line(&sh, "env");
    CHECK(strstr(b.s, "NAME") == b.s && strstr(b.s, "EDITOR") && strstr(b.s, "vi"));
    CHECK(nsh_line(&sh, "env 'GREETING=hello world' X_1=") == 0);
    CHECK_STR(nsh_env_get(&sh, "GREETING"), "hello world");
    CHECK_STR(nsh_env_get(&sh, "X_1"), "");
    CHECK(nsh_line(&sh, "env del X_1 GREETING") == 0 && sh.env_n == 2);
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "env del X_1") == 1);
    CHECK_STR(b.s, "env: X_1: not set\n");
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "env PATH=/x") == 2);
    CHECK_STR(b.s, "env: PATH is set by path\n");
    CHECK(nsh_line(&sh, "env 1X=a") == 2);
    CHECK(nsh_line(&sh, "env =a") == 2);
    CHECK(nsh_line(&sh, "env NOEQUALS") == 2);
    CHECK(nsh_env_set(&sh, "PWD", "/") == -1);
    char big[NSH_ENV_LEN];
    memset(big, 'v', sizeof big - 1);
    big[sizeof big - 1] = 0;
    CHECK(nsh_env_set(&sh, "BIG", big) == -1);
    for (int i = sh.env_n; i < NSH_ENV_MAX; i++) {
        char name[16];
        snprintf(name, sizeof name, "V%d", i);
        CHECK(nsh_env_set(&sh, name, "x") == 0);
    }
    CHECK(nsh_env_set(&sh, "ONE_MORE", "x") == -1);
    CHECK(nsh_env_set(&sh, "LANG", "ru") == 0); /* replacing needs no room */

    /* source: a missing file, the nesting bound, no reader. */
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "source /none") == 1);
    CHECK_STR(b.s, "source: /none: cannot read\n");
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "source /loop") == 1);
    CHECK(strstr(b.s, "nested too deep") != nullptr);
    nsh_init(&sh, &out, (struct nsh_ops){0});
    CHECK(nsh_source(&sh, "/x", true) == 0);
    CHECK(nsh_line(&sh, "source /x") == 1);
}

struct mount_capture {
    unsigned calls;
    char source[NSH_PATH_MAX];
    char target[NSH_PATH_MAX];
};

static int fake_mount(void *ctx, const char *source, const char *target) {
    struct mount_capture *capture = ctx;
    ++capture->calls;
    snprintf(capture->source, sizeof capture->source, "%s", source ? source : "");
    snprintf(capture->target, sizeof capture->target, "%s", target);
    return 0;
}

static void test_nsh_mount(void) {
    struct mount_capture capture = {0};
    struct buf b;
    struct pad out;
    pad_open_text(&out, sink_of(&b));
    struct nsh sh;
    nsh_init(&sh, &out, (struct nsh_ops){.ctx = &capture, .bind_mount = fake_mount});
    CHECK(nsh_line(&sh, "wd /tmp") == 0);
    CHECK(nsh_line(&sh, "mount ../usb ./bind") == 0);
    CHECK(capture.calls == 1);
    CHECK_STR(capture.source, "/usb");
    CHECK_STR(capture.target, "/tmp/bind");
    CHECK(nsh_line(&sh, "umount bind") == 0);
    CHECK(capture.calls == 2);
    CHECK_STR(capture.source, "");
    CHECK_STR(capture.target, "/tmp/bind");
    CHECK(nsh_line(&sh, "mount /usb") == 2 && capture.calls == 2);
}

static long g_killed;

static int fake_kill(void *ctx, long pid) {
    (void)ctx;
    if (pid != 4097)
        return -1;
    g_killed = pid;
    return 0;
}

static void test_nsh_kill(void) {
    struct buf b;
    struct pad out;
    pad_open_text(&out, sink_of(&b));
    struct nsh sh;
    nsh_init(&sh, &out, (struct nsh_ops){.kill = fake_kill});
    CHECK(nsh_line(&sh, "kill 4097") == 0 && g_killed == 4097);
    CHECK(nsh_line(&sh, "kill 12") == 1);
    CHECK_STR(b.s, "kill: 12: no program of this shell\n");
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "kill x1") == 2);
    CHECK_STR(b.s, "kill: x1: not a pid\n");
    CHECK(nsh_line(&sh, "kill") == 2);
    nsh_init(&sh, &out, (struct nsh_ops){0});
    CHECK(nsh_line(&sh, "kill 4097") == 1);
}

static long g_sig_pid;
static int g_sig;

static int fake_signal(void *ctx, long pid, int sig) {
    (void)ctx;
    if (pid != 4097)
        return -1;
    g_sig_pid = pid;
    g_sig = sig;
    return 0;
}

static void test_nsh_sigp(void) {
    struct buf b;
    struct pad out;
    pad_open_text(&out, sink_of(&b));
    struct nsh sh;
    nsh_init(&sh, &out, (struct nsh_ops){.signal = fake_signal});
    CHECK(nsh_line(&sh, "sigp TERM 4097") == 0 && g_sig_pid == 4097 && g_sig == 15);
    CHECK(nsh_line(&sh, "sigp SIGKILL 4097") == 0 && g_sig == 9);
    CHECK(nsh_line(&sh, "sigp 0 4097") == 0 && g_sig == 0);
    CHECK(nsh_line(&sh, "sigp 10 4097") == 0 && g_sig == 10);
    CHECK(nsh_line(&sh, "sigp TERM 12") == 1);
    CHECK_STR(b.s, "sigp: 12: no program of this shell\n");
    pad_open_text(&out, sink_of(&b));
    CHECK(nsh_line(&sh, "sigp BOGUS 4097") == 2);
    CHECK_STR(b.s, "sigp: BOGUS: not a signal\n");
    CHECK(nsh_line(&sh, "sigp 200 4097") == 2);
    CHECK(nsh_line(&sh, "sigp TERM x1") == 2);
    CHECK(nsh_line(&sh, "sigp TERM") == 2);
    nsh_init(&sh, &out, (struct nsh_ops){0});
    CHECK(nsh_line(&sh, "sigp TERM 4097") == 1);
}

static void test_keymap(void) {
    struct lw_keys k;
    lw_keys_init(&k);
    uint32_t cp;
    CHECK(lw_keys_feed(&k, 0x70004, 1, &cp) == LW_K_CHAR && cp == 'a');
    CHECK(lw_keys_feed(&k, 0x70004, 0, &cp) == LW_K_NONE);
    CHECK(lw_keys_feed(&k, 0x700E1, 1, &cp) == LW_K_NONE);
    CHECK(lw_keys_feed(&k, 0x70004, 1, &cp) == LW_K_CHAR && cp == 'A');
    CHECK(lw_keys_feed(&k, 0x7001E, 1, &cp) == LW_K_CHAR && cp == '!');
    CHECK(lw_keys_feed(&k, 0x700E1, 0, &cp) == LW_K_NONE);
    CHECK(lw_keys_feed(&k, 0x70039, 1, &cp) == LW_K_NONE); /* caps lock */
    CHECK(lw_keys_feed(&k, 0x70005, 1, &cp) == LW_K_CHAR && cp == 'B');
    CHECK(lw_keys_feed(&k, 0x7001E, 1, &cp) == LW_K_CHAR && cp == '1');
    CHECK(lw_keys_feed(&k, 0x70028, 1, &cp) == LW_K_ENTER);
    CHECK(lw_keys_feed(&k, 0x7002A, 1, &cp) == LW_K_BACKSPACE);
    CHECK(lw_keys_feed(&k, 0x70038, 1, &cp) == LW_K_CHAR && cp == '/');
    CHECK(lw_keys_feed(&k, 0x700E0, 1, &cp) == LW_K_NONE);
    CHECK(lw_keys_feed(&k, 0x70006, 1, &cp) == LW_K_CANCEL);
    CHECK(lw_keys_feed(&k, 0x90001, 1, &cp) == LW_K_NONE); /* a button page */
    CHECK(lw_keys_layout(&k, 0x70006, 1) == 'c' && lw_keys_layout(&k, 0x70006, 0) == 0);
    lw_keys_release(&k);
    CHECK(lw_keys_layout(&k, 0x70006, 1) == 'c' && lw_keys_modifiers(&k) == 0);
}

/* What the keys of `script` type: "+shift q -shift", a layout's worth. */
static struct nk_typed press(struct nk_keyboard *k, uint32_t key) {
    const struct nk_typed t = nk_feed(k, key, 1);
    (void)nk_feed(k, key, 0);
    return t;
}

static bool types(struct nk_keyboard *k, uint32_t key, uint32_t want) {
    const struct nk_typed t = press(k, key);
    return t.length == 1 && t.text[0] == want;
}

static void test_layouts(void) {
    enum { A = 0x04, C = 0x06, E = 0x08, Q = 0x14, X = 0x1B, SPACE = 0x2C, QUOTE = 0x34, EQUAL = 0x2E, CAPS = 0x39,
           NUM = 0x53, PAD1 = 0x59, CTRL = 0xE0, SHIFT = 0xE1, ALT = 0xE2, SUPER = 0xE3, ALTGR = 0xE6 };
    CHECK(nk_layout_count() > 40 && nk_layout_find("ua", 2) && !nk_layout_find("ua", 1) && !nk_layout_find("xx", 2));
    for (size_t i = 0; i < nk_layout_count(); i++) {
        const struct nk_layout *l = nk_layout_at(i);
        CHECK(nk_layout_find(nk_layout_id(l), strlen(nk_layout_id(l))) == l);
        CHECK(strlen(nk_layout_label(l)) == 2 && nk_layout_character(l, SPACE, 0) == ' ');
    }
    struct nk_keyboard k;
    nk_keyboard_init(&k);
    CHECK(k.count == 1 && types(&k, Q, 'q'));
    CHECK(!press(&k, SPACE).switched);
    nk_keyboard_setup(&k, "us, ua,zz,us,de", NK_SWITCH_ALT_SHIFT);
    CHECK(k.count == 3 && k.active == 0);

    /* Alt+Shift: when let go, and not when it was part of a shortcut. */
    nk_feed(&k, ALT, 1);
    CHECK(!nk_feed(&k, SHIFT, 1).switched && k.active == 0);
    CHECK(nk_feed(&k, SHIFT, 0).switched && k.active == 1);
    CHECK(!nk_feed(&k, ALT, 0).switched && k.active == 1);
    CHECK(types(&k, Q, 0x439));
    nk_feed(&k, SHIFT, 1);
    CHECK(types(&k, Q, 0x419));
    nk_feed(&k, ALT, 1);
    CHECK(press(&k, 0x2B).length == 0);
    CHECK(!nk_feed(&k, ALT, 0).switched && !nk_feed(&k, SHIFT, 0).switched && k.active == 1);
    press(&k, CAPS);
    CHECK(types(&k, Q, 0x419) && types(&k, 0x1E, '1'));
    press(&k, CAPS);

    /* A shortcut is the Latin letter in any layout; AltGr is no Alt here. */
    nk_feed(&k, CTRL, 1);
    const struct nk_typed copy = nk_feed(&k, C, 1);
    CHECK(copy.length == 0 && copy.symbol == 'c' && nk_modifiers(&k) == (NK_MOD_CONTROL | NK_MOD_NUM));
    nk_keyboard_release(&k);
    CHECK(k.active == 1);
    nk_feed(&k, ALTGR, 1);
    CHECK(types(&k, 0x18, 0x491) && !(nk_modifiers(&k) & NK_MOD_ALT)); /* the Ukrainian letter with an upturn */
    nk_feed(&k, ALTGR, 0);

    /* Dead keys. */
    nk_choose(&k, 2);
    CHECK(press(&k, EQUAL).length == 0 && types(&k, E, 0xE9));                    /* acute, e */
    CHECK(press(&k, EQUAL).length == 0 && types(&k, SPACE, 0xB4));                 /* alone */
    CHECK(press(&k, EQUAL).length == 0 && types(&k, EQUAL, 0xB4) && k.dead == 0);  /* twice */
    CHECK(press(&k, EQUAL).length == 0);
    const struct nk_typed both = press(&k, X);
    CHECK(both.length == 2 && both.text[0] == 0xB4 && both.text[1] == 'x');
    CHECK(press(&k, EQUAL).length == 0 && press(&k, 0x2B).length == 0 && k.dead); /* Tab in between: still waits */
    nk_choose(&k, 0);
    CHECK(k.dead == 0);

    /* The other ways to switch. */
    nk_keyboard_setup(&k, "us,ua", NK_SWITCH_SUPER_SPACE);
    nk_feed(&k, SUPER, 1);
    const struct nk_typed space = press(&k, SPACE);
    CHECK(space.switched && space.consumed && space.length == 0 && k.active == 1);
    nk_feed(&k, SUPER, 0);
    CHECK(types(&k, SPACE, ' '));
    nk_keyboard_setup(&k, "us,ua", NK_SWITCH_CAPS);
    CHECK(k.active == 1); /* the layout in front stays in front */
    CHECK(press(&k, CAPS).switched && k.active == 0 && !k.caps);
    nk_feed(&k, SHIFT, 1);
    CHECK(!press(&k, CAPS).switched && k.caps);
    nk_feed(&k, SHIFT, 0);
    nk_keyboard_setup(&k, "ua,de", NK_SWITCH_CTRL_SHIFT);
    CHECK(k.active == 0 && nk_symbol(&k, 0x1C) == 'z'); /* the user's own Latin layout: Z where US has Y */
    nk_feed(&k, CTRL, 1);
    nk_feed(&k, SHIFT, 1);
    CHECK(nk_feed(&k, CTRL, 0).switched && k.active == 1);
    nk_keyboard_setup(&k, "", nk_switch_named("none"));
    CHECK(k.count == 1 && k.layouts[0] == nk_layout_at(0) && k.switch_by == NK_SWITCH_NONE);
    CHECK(nk_switch_named("caps") == NK_SWITCH_CAPS && nk_switch_named("what") == NK_SWITCH_ALT_SHIFT);

    nk_keyboard_init(&k);
    CHECK(types(&k, PAD1, '1') && types(&k, 0x57, '+'));
    press(&k, NUM);
    CHECK(press(&k, PAD1).length == 0);
}

static void test_term(void) {
    enum { W = 200, H = 120 };
    static uint32_t px[W * H], work[W * H];
    struct gfx_surface s = {px, W, W, H, GFX_FMT_XRGB8888};
    struct lw_term t;
    lw_term_init(&t, &s, work, 20, H);
    lw_term_clear(&t);
    int lo, hi;
    CHECK(lw_term_take_dirty(&t, &lo, &hi) && lo == 20 && hi == H);
    CHECK(!lw_term_take_dirty(&t, &lo, &hi));
    struct pad p;
    pad_open_records(&p, lw_term_records(&t));
    pad_text(&p, PAD_NORMAL, "hello");
    CHECK(t.y == 20 + GFX_CELL_H + 2);
    const char *head[] = {"A", "B"};
    pad_table_begin(&p, 2, head);
    const char *row[] = {"1", "2"};
    pad_table_row(&p, row);
    pad_table_end(&p);
    CHECK(t.y > 20 + 2 * GFX_CELL_H);
    /* Fill past the bottom: the area scrolls, y stays inside. */
    for (int i = 0; i < 20; i++)
        pad_text(&p, PAD_NORMAL, "line %d", i);
    CHECK(t.y <= H && t.y > 20);
    lw_term_input(&t, "$ ", "ls", 2);
    CHECK(lw_term_take_dirty(&t, &lo, &hi) && lo == 20);
    /* The header rows above the area were never touched. */
    bool clean = true;
    for (int i = 0; i < W * 20; i++)
        clean = clean && px[i] == 0;
    CHECK(clean);
}

int main(void) {
    test_nsh_mount();
    test_gfx();
    test_keymap();
    test_layouts();
    test_term();
    test_pad_text();
    test_pad_wire();
    test_pad_draw();
    test_pad_ask();
    test_login();
    test_login_plain();
    test_login_screen();
    test_login_given();
    test_desklogin_ask();
    test_desklogin_view();
    test_nsh_parse();
    test_nsh_path();
    test_nsh_run();
    test_nsh_kill();
    test_nsh_sigp();
    test_nsh_search();
    test_nsh_env();
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
