/* libpad: records on the shared ring of include/proto/pad.nidl (padwire.h). */
#include <nomad/pad.h>
#include <nomad/padwire.h>
#include <nomad/proto/pad.h>

#include <string.h>

#define HDR_MAGIC 0
#define HDR_VERSION 8
#define HDR_CAPACITY 12
#define HDR_HEAD 16
#define HDR_TAIL 24
#define HDR_KICK 32
#define HDR_CLOSED 36
#define HDR_ROOM 40
#define HDR_ANSWER 44
#define REC_HDR 8u
#define PAYLOAD_MAX (NM_PAD_RECORD_MAX - REC_HDR)

static uint64_t *word64(const struct pad_ring *r, size_t off) {
    return (uint64_t *)(void *)(r->base + off);
}

static uint32_t *word32(const struct pad_ring *r, size_t off) {
    return (uint32_t *)(void *)(r->base + off);
}

static unsigned char *data(const struct pad_ring *r, uint64_t pos) {
    return r->base + NM_PAD_DATA_OFFSET + pos;
}

static size_t align8(size_t n) {
    return (n + 7) & ~(size_t)7;
}

void pad_ring_stamp(struct pad_ring *r, size_t frame_bytes) {
    r->capacity = (uint32_t)((frame_bytes - NM_PAD_DATA_OFFSET) & ~(size_t)7);
    memset(r->base, 0, NM_PAD_RING_HEADER_LEN);
    __atomic_store_n(word32(r, HDR_VERSION), (uint32_t)NM_PAD_VERSION, __ATOMIC_RELAXED);
    __atomic_store_n(word32(r, HDR_CAPACITY), r->capacity, __ATOMIC_RELAXED);
    __atomic_store_n(word64(r, HDR_MAGIC), NM_PAD_RING_MAGIC, __ATOMIC_RELEASE);
}

int pad_ring_check(struct pad_ring *r, size_t frame_bytes) {
    if (__atomic_load_n(word64(r, HDR_MAGIC), __ATOMIC_ACQUIRE) != NM_PAD_RING_MAGIC ||
        __atomic_load_n(word32(r, HDR_VERSION), __ATOMIC_RELAXED) != NM_PAD_VERSION)
        return -1;
    uint32_t cap = __atomic_load_n(word32(r, HDR_CAPACITY), __ATOMIC_RELAXED);
    if (cap < NM_PAD_RECORD_MAX || cap % 8 || cap > frame_bytes - NM_PAD_DATA_OFFSET)
        return -1;
    r->capacity = cap;
    return 0;
}

/* --- The producer ------------------------------------------------------- */

static void put_header(unsigned char *at, uint32_t len, unsigned kind, unsigned arg) {
    unsigned char h[REC_HDR] = {
        (unsigned char)len, (unsigned char)(len >> 8), (unsigned char)(len >> 16), (unsigned char)(len >> 24),
        (unsigned char)kind, (unsigned char)(kind >> 8), (unsigned char)arg, (unsigned char)(arg >> 8),
    };
    memcpy(at, h, sizeof h);
}

/* The put's own body, reporting the tail it saw when the ring had no
 * room (the wait's comparison point: a tail past it is room). */
static enum pad_put ring_put(struct pad_ring *r, unsigned kind, unsigned arg, const void *payload, size_t len,
                             bool *kick, uint64_t *stalled_tail) {
    *kick = false;
    if (__atomic_load_n(word32(r, HDR_CLOSED), __ATOMIC_ACQUIRE))
        return PAD_PUT_CLOSED;
    if (len > PAYLOAD_MAX)
        len = PAYLOAD_MAX;
    uint64_t cap = r->capacity;
    uint64_t head = __atomic_load_n(word64(r, HDR_HEAD), __ATOMIC_RELAXED);
    uint64_t tail = __atomic_load_n(word64(r, HDR_TAIL), __ATOMIC_ACQUIRE);
    size_t adv = align8(REC_HDR + len);
    uint64_t pos = head % cap;
    uint64_t skip = pos + adv > cap ? cap - pos : 0;
    uint64_t used = head - tail;
    if (used > cap || cap - used < skip + adv) {
        *stalled_tail = tail;
        return PAD_PUT_FULL;
    }
    if (skip) {
        put_header(data(r, pos), REC_HDR, NM_PAD_KIND_SKIP, 0);
        head += skip;
        pos = 0;
    }
    unsigned char *at = data(r, pos);
    put_header(at, (uint32_t)(REC_HDR + len), kind, arg);
    if (len)
        memcpy(at + REC_HDR, payload, len);
    memset(at + REC_HDR + len, 0, adv - REC_HDR - len);
    __atomic_store_n(word64(r, HDR_HEAD), head + adv, __ATOMIC_RELEASE);
    *kick = __atomic_exchange_n(word32(r, HDR_KICK), 1, __ATOMIC_ACQ_REL) == 0;
    return PAD_PUT_OK;
}

enum pad_put pad_ring_put(struct pad_ring *r, unsigned kind, unsigned arg, const void *payload, size_t len, bool *kick) {
    uint64_t stalled_tail;
    return ring_put(r, kind, arg, payload, len, kick, &stalled_tail);
}

uint64_t pad_ring_want_room(struct pad_ring *r) {
    __atomic_store_n(word32(r, HDR_ROOM), 1, __ATOMIC_SEQ_CST);
    return __atomic_load_n(word64(r, HDR_TAIL), __ATOMIC_SEQ_CST);
}

bool pad_ring_room_claim(struct pad_ring *r) {
    return __atomic_exchange_n(word32(r, HDR_ROOM), 0, __ATOMIC_SEQ_CST) != 0;
}

static void wipe(void *at, size_t n) {
    volatile unsigned char *b = at;
    while (n--)
        *b++ = 0;
}

int pad_ring_take_answer(struct pad_ring *r, char *buf, size_t cap) {
    uint32_t word = __atomic_load_n(word32(r, HDR_ANSWER), __ATOMIC_ACQUIRE);
    if (word == 0)
        return -1;
    int got = -2;
    buf[0] = 0;
    if (word != NM_PAD_ANSWER_NONE && word - 1 <= NM_PAD_ANSWER_MAX && word - 1 < cap) {
        memcpy(buf, r->base + NM_PAD_ANSWER_OFFSET, word - 1);
        buf[word - 1] = 0;
        got = (int)(word - 1);
    }
    wipe(r->base + NM_PAD_ANSWER_OFFSET, NM_PAD_ANSWER_MAX);
    __atomic_store_n(word32(r, HDR_ANSWER), 0, __ATOMIC_RELEASE);
    return got;
}

static void wire_put(struct pad *p, unsigned kind, unsigned arg, const void *payload, size_t len) {
    if (p->closed)
        return;
    uint64_t stalled_tail = 0;
    for (;;) {
        bool kick;
        enum pad_put st = ring_put(&p->ring, kind, arg, payload, len, &kick, &stalled_tail);
        if (kick && p->io.kick)
            p->io.kick(p->io.ctx);
        if (st == PAD_PUT_OK)
            return;
        if (st == PAD_PUT_CLOSED) {
            p->closed = true;
            return;
        }
        /* Full: make sure the consumer knows, then wait for room —
         * room for THIS write, i.e. a tail past the stalled one. */
        if (__atomic_exchange_n(word32(&p->ring, HDR_KICK), 1, __ATOMIC_ACQ_REL) == 0 && p->io.kick)
            p->io.kick(p->io.ctx);
        if (!p->io.wait || !p->io.wait(p->io.ctx, stalled_tail)) {
            p->error = 1;
            return;
        }
    }
}

void pad_open_wire(struct pad *p, struct pad_ring ring, struct pad_wire_io io) {
    *p = (struct pad){.backend = PAD_BACKEND_WIRE, .ring = ring, .io = io};
}

static void whole(struct pad *p, bool on) {
    if (p->io.lock)
        p->io.lock(p->io.ctx, on);
}

/* The longest prefix of s[0..n) that ends on a UTF-8 boundary and
 * holds at most `max` bytes. */
static size_t utf8_cut(const char *s, size_t n, size_t max) {
    if (n <= max)
        return n;
    while (max > 0 && ((unsigned char)s[max] & 0xC0) == 0x80)
        max--;
    return max;
}

void pad__wire_text(struct pad *p, enum pad_style style, const char *line, size_t n) {
    /* One record per payload: a long line travels as fragments, each
     * cut at RECORD_MAX on a UTF-8 boundary (the console shows each
     * record as its own row, so nothing is lost to the ring's record
     * budget). An empty line keeps its one empty record. */
    whole(p, true);
    do {
        size_t take = utf8_cut(line, n, PAYLOAD_MAX);
        wire_put(p, NM_PAD_KIND_TEXT, (unsigned)style, line, take);
        line += take;
        n -= take;
    } while (n);
    whole(p, false);
}

/* One row's cells, each NUL-terminated, after `prefix` bytes; cut so
 * the record fits. Returns the payload length. */
static size_t pack_row(const struct pad_table *t, int row, unsigned char *buf, size_t prefix) {
    size_t room = PAYLOAD_MAX - prefix, total = 0;
    for (int c = 0; c < t->cols; c++)
        total += strlen(pad_table_cell(t, row, c)) + 1;
    size_t limit = total <= room ? SIZE_MAX : room / (size_t)t->cols - 1;
    size_t at = prefix;
    for (int c = 0; c < t->cols; c++) {
        const char *cell = pad_table_cell(t, row, c);
        size_t n = strlen(cell);
        if (n > limit)
            n = utf8_cut(cell, n, limit);
        memcpy(buf + at, cell, n);
        at += n;
        buf[at++] = 0;
    }
    return at;
}

void pad__wire_table(struct pad *p, const struct pad_table *t) {
    static unsigned char buf[PAYLOAD_MAX];
    whole(p, true);
    for (int c = 0; c < t->cols; c++)
        buf[c] = t->align[c] == PAD_RIGHT ? (unsigned char)NM_PAD_ALIGN_RIGHT : (unsigned char)NM_PAD_ALIGN_LEFT;
    size_t len = pack_row(t, 0, buf, (size_t)t->cols);
    wire_put(p, NM_PAD_KIND_TABLE, (unsigned)t->cols, buf, len);
    for (int r = 1; r < t->rows; r++) {
        len = pack_row(t, r, buf, 0);
        wire_put(p, NM_PAD_KIND_ROW, (unsigned)t->cols, buf, len);
    }
    wire_put(p, NM_PAD_KIND_END, 0, nullptr, 0);
    whole(p, false);
}

/* --- The consumer -------------------------------------------------------- */

void pad_reader_init(struct pad_reader *rd, long max_rows) {
    *rd = (struct pad_reader){.max_rows = max_rows};
}

/* Splits `n` bytes into exactly `cols` NUL-terminated cells. */
static bool split_cells(char *s, size_t n, int cols, const char *cells[]) {
    size_t at = 0;
    for (int c = 0; c < cols; c++) {
        if (at >= n)
            return false;
        const char *end = memchr(s + at, 0, n - at);
        if (!end)
            return false;
        cells[c] = s + at;
        at = (size_t)(end - s) + 1;
    }
    return at == n;
}

static void end_table(struct pad_reader *rd, struct pad *out) {
    (void)pad_table_end(out);
    if (rd->dropped)
        pad_text(out, PAD_DIM, "(%ld more rows not shown)", rd->dropped);
    rd->cols = 0;
    rd->rows = rd->dropped = 0;
}

/* Replays one record; false when it is malformed. */
static bool replay(struct pad_reader *rd, struct pad *out, unsigned kind, unsigned arg, char *payload,
                   size_t n) {
    const char *cells[PAD_MAX_COLS];
    switch (kind) {
    case NM_PAD_KIND_TEXT:
        if (rd->cols)
            return false;
        payload[n] = 0;
        pad_text(out, arg < PAD_STYLE_COUNT ? (enum pad_style)arg : PAD_NORMAL, "%s", payload);
        return true;
    case NM_PAD_KIND_TABLE: {
        int cols = (int)arg;
        if (rd->cols || cols < 1 || cols > PAD_MAX_COLS || n < (size_t)cols ||
            !split_cells(payload + cols, n - (size_t)cols, cols, cells))
            return false;
        rd->cols = cols;
        rd->rows = rd->dropped = 0;
        (void)pad_table_begin(out, cols, cells);
        for (int c = 0; c < cols; c++)
            pad_table_align(out, c, payload[c] == NM_PAD_ALIGN_RIGHT ? PAD_RIGHT : PAD_LEFT);
        return true;
    }
    case NM_PAD_KIND_ROW:
        if (!rd->cols || (int)arg != rd->cols || !split_cells(payload, n, rd->cols, cells))
            return false;
        if (rd->rows < rd->max_rows) {
            (void)pad_table_row(out, cells);
            rd->rows++;
        } else {
            rd->dropped++;
        }
        return true;
    case NM_PAD_KIND_ASK:
        if (rd->cols || rd->asking || arg > NM_PAD_ASK_SECRET)
            return false;
        rd->asking = true;
        rd->secret = arg == NM_PAD_ASK_SECRET;
        n = utf8_cut(payload, n, sizeof rd->prompt - 1);
        for (size_t i = 0; i < n; i++)
            rd->prompt[i] = (unsigned char)payload[i] < 0x20 || payload[i] == 0x7F ? ' ' : payload[i];
        rd->prompt[n] = 0;
        return true;
    case NM_PAD_KIND_END:
        if (!rd->cols || n)
            return false;
        end_table(rd, out);
        return true;
    default:
        return false;
    }
}

static long broken(struct pad_ring *r, struct pad_reader *rd, struct pad *out) {
    rd->broken = true;
    pad_reader_finish(r, rd, out);
    pad_text(out, PAD_ERROR, "(the program's output was malformed and is cut here)");
    return -1;
}

long pad_wire_take(struct pad_ring *r, struct pad_reader *rd, struct pad *out, long budget) {
    /* One spare byte terminates a text payload in place. */
    static char rec[NM_PAD_RECORD_MAX + 1];
    if (rd->broken)
        return -1;
    __atomic_store_n(word32(r, HDR_KICK), 0, __ATOMIC_SEQ_CST);
    uint64_t cap = r->capacity;
    uint64_t tail = __atomic_load_n(word64(r, HDR_TAIL), __ATOMIC_RELAXED);
    long taken = 0;
    while (taken < budget) {
        uint64_t head = __atomic_load_n(word64(r, HDR_HEAD), __ATOMIC_ACQUIRE);
        uint64_t avail = head - tail;
        if (avail == 0)
            break;
        uint64_t pos = tail % cap;
        /* The header is read before the record's length is known, so
         * its bounds are the ring's own geometry: pos comes from the
         * shared, client-writable tail, and a pos near the end must
         * not read past the data area. */
        if (avail > cap || avail < REC_HDR || pos + REC_HDR > cap)
            return broken(r, rd, out);
        unsigned char h[REC_HDR];
        memcpy(h, data(r, pos), sizeof h);
        uint32_t len = (uint32_t)h[0] | (uint32_t)h[1] << 8 | (uint32_t)h[2] << 16 | (uint32_t)h[3] << 24;
        unsigned kind = (unsigned)h[4] | (unsigned)h[5] << 8;
        unsigned arg = (unsigned)h[6] | (unsigned)h[7] << 8;
        if (kind == NM_PAD_KIND_SKIP) {
            if (len != REC_HDR || avail < cap - pos)
                return broken(r, rd, out);
            tail += cap - pos;
            __atomic_store_n(word64(r, HDR_TAIL), tail, __ATOMIC_RELEASE);
            continue;
        }
        size_t adv = align8(len);
        if (len < REC_HDR || len > NM_PAD_RECORD_MAX || pos + adv > cap || avail < adv)
            return broken(r, rd, out);
        memcpy(rec, data(r, pos), len);
        tail += adv;
        __atomic_store_n(word64(r, HDR_TAIL), tail, __ATOMIC_RELEASE);
        if (!replay(rd, out, kind, arg, rec + REC_HDR, len - REC_HDR))
            return broken(r, rd, out);
        taken++;
    }
    return taken;
}

void pad_ring_answer(struct pad_ring *r, struct pad_reader *rd, struct pad *out, const char *text, size_t len) {
    if (!rd->asking)
        return;
    uint32_t word = (uint32_t)NM_PAD_ANSWER_NONE;
    if (text && len <= NM_PAD_ANSWER_MAX) {
        memcpy(r->base + NM_PAD_ANSWER_OFFSET, text, len);
        word = (uint32_t)len + 1;
        if (!rd->secret)
            pad_text(out, PAD_DIM, "%s%.*s", rd->prompt, (int)len, text);
    }
    rd->asking = false;
    __atomic_store_n(word32(r, HDR_ANSWER), word, __ATOMIC_RELEASE);
}

void pad_reader_finish(struct pad_ring *r, struct pad_reader *rd, struct pad *out) {
    if (rd->cols)
        end_table(rd, out);
    rd->asking = false;
    __atomic_store_n(word32(r, HDR_CLOSED), 1, __ATOMIC_RELEASE);
}

void pad_ring_restart(struct pad_ring *r, struct pad_reader *rd, struct pad *out, size_t frame_bytes) {
    /* A client that goes on writing does not keep the console here. */
    for (int i = 0; i < 64 && !rd->broken && pad_wire_take(r, rd, out, 256) > 0; i++) {}
    if (!rd->broken)
        pad_reader_finish(r, rd, out);
    memset_explicit(r->base + NM_PAD_ANSWER_OFFSET, 0, NM_PAD_ANSWER_MAX);
    pad_ring_stamp(r, frame_bytes);
    pad_reader_init(rd, rd->max_rows);
}
