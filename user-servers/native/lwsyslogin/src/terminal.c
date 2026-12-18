#include "terminal.h"
#include "login.h"

#include <nomad.h>
#include <nomad/gfx.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/proto/term.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* After lwsyslogin's log window (0x623...) and pad ring (0x624...). */
#define GRID_VA UINT64_C(0x625000000000)
#define GRID_LEN (4096u << NM_TERM_GRID_ORDER)
#define GRID_CELLS ((GRID_LEN - NM_TERM_CELLS_OFFSET) / NM_TERM_CELL_LEN)
#define INPUT_VA (GRID_VA + GRID_LEN)
#define INPUT_LEN (4096u << NM_TERM_INPUT_RING_ORDER)
#define INPUT_CAPACITY (INPUT_LEN - 4096u)
#define STATE_VA (INPUT_VA + INPUT_LEN)
#define STATE_LEN (4096u << NM_TERM_STATE_ORDER)
#define INPUT_MAGIC UINT64_C(0x3130304752444D4E)
#define INPUT_CTL 64u
#define INPUT_DATA 4096u
#define TITLE_HEIGHT 16

struct lw_terminal {
    uint64_t badge, door, grid, input, state;
    unsigned version; /* the version the session was opened in (0 — not yet) */
    uint64_t wakes[NM_TERM_WAKES_MAX]; /* SET_WAKE lanes; 0 — free */
    uint64_t head, generation;
    uint64_t dirty[NM_TERM_ROWS_MAX / 64];
    uint64_t last_title, last_bell, ticks_per_ms;
    uint32_t cols, rows, epoch, cursor, flags, title_gen, bell;
    bool opened, closed, redraw, phase, title_pending, grid_mapped, input_mapped, state_mapped;
    char title[64];
    size_t title_len;
    uint64_t *saved, *scratch;
};

static uint32_t *grid32(size_t offset) {
    return (uint32_t *)(uintptr_t)(GRID_VA + offset);
}

static uint64_t *grid64(size_t offset) {
    return (uint64_t *)(uintptr_t)(GRID_VA + offset);
}

static uint64_t *input64(size_t offset) {
    return (uint64_t *)(uintptr_t)(INPUT_VA + offset);
}

static uint64_t *state64(size_t offset) {
    return (uint64_t *)(uintptr_t)(STATE_VA + offset);
}

/* Each lane gets a word; a full one already holds a wake, a closed one
 * goes. */
static void ring(struct lw_terminal *term) {
    for (size_t i = 0; i < NM_TERM_WAKES_MAX; ++i) {
        if (term->wakes[i] && nomad_ipc_try_send(term->wakes[i], NOMAD_CAP_REF, 1) == -NOMAD_E_IPC_CLOSED) {
            (void)nomad_cap_destroy(term->wakes[i]);
            term->wakes[i] = 0;
        }
    }
}

static bool event_push(struct lw_terminal *term, const struct nm_term_term_event *event) {
    uint64_t tail = __atomic_load_n(input64(INPUT_CTL + 8), __ATOMIC_ACQUIRE);
    if (tail % NM_TERM_TERM_EVENT_LEN != 0 || term->head - tail > INPUT_CAPACITY - NM_TERM_TERM_EVENT_LEN)
        return false;
    uint8_t *dst = (uint8_t *)(uintptr_t)(INPUT_VA + INPUT_DATA + term->head % INPUT_CAPACITY);
    nm_term_term_event_encode(event, dst, NM_TERM_TERM_EVENT_LEN);
    term->head += NM_TERM_TERM_EVENT_LEN;
    __atomic_store_n(input64(INPUT_CTL), term->head, __ATOMIC_RELEASE);
    ring(term);
    return true;
}

/* SET_WAKE: keep the lane and ring it once, which tells the client that
 * lanes work here. Whether the cap was kept. */
static bool add_wake(struct lw_terminal *term, uint64_t lane) {
    nomad_cap_info_t info;
    if (term->closed || nomad_cap_info(lane, NOMAD_CAP_REF, &info, sizeof info) < 0 ||
        info.object_type != NOMAD_KOBJ_CHANNEL || !(info.rights_kind & NOMAD_RIGHT_WRITE))
        return false;
    ring(term); /* drops the closed ones first */
    for (size_t i = 0; i < NM_TERM_WAKES_MAX; ++i) {
        if (!term->wakes[i]) {
            term->wakes[i] = lane;
            (void)nomad_ipc_try_send(lane, NOMAD_CAP_REF, 1);
            return true;
        }
    }
    return false;
}

struct lw_terminal *lw_terminal_create(const struct gfx_surface *surface, uint64_t badge) {
    if (surface->width < 8 || surface->height < TITLE_HEIGHT + 16)
        return nullptr;
    struct lw_terminal *term = calloc(1, sizeof *term);
    if (!term)
        return nullptr;
    term->badge = badge;
    term->epoch = 1;
    term->redraw = true;
    term->ticks_per_ms = (uint64_t)nomad_time_freq() / 1000;
    if (term->ticks_per_ms == 0)
        term->ticks_per_ms = 1;
    term->cols = (uint32_t)(surface->width / 8);
    if (term->cols > 1024)
        term->cols = 1024;
    term->rows = (uint32_t)((surface->height - TITLE_HEIGHT) / 16);
    if (term->rows > NM_TERM_ROWS_MAX)
        term->rows = NM_TERM_ROWS_MAX;
    if (term->rows > GRID_CELLS / term->cols)
        term->rows = (uint32_t)(GRID_CELLS / term->cols);
    size_t count = (size_t)term->cols * term->rows;
    term->saved = calloc(count, sizeof *term->saved);
    term->scratch = malloc(count * sizeof *term->scratch);
    int64_t door = nomad_ipc_channel_create(16);
    int64_t grid = nm_frame_alloc(NM_TERM_GRID_ORDER);
    int64_t input = nm_frame_alloc(NM_TERM_INPUT_RING_ORDER);
    int64_t state = nm_frame_alloc(NM_TERM_STATE_ORDER);
    term->door = door > 0 ? (uint64_t)door : 0;
    term->grid = grid > 0 ? (uint64_t)grid : 0;
    term->input = input > 0 ? (uint64_t)input : 0;
    term->state = state > 0 ? (uint64_t)state : 0;
    if (!term->saved || !term->scratch || !term->door || !term->grid || !term->input || !term->state) {
        char why[72];
        snprintf(why, sizeof why, "terminal: ch=%d grid=%d input=%d buffers=%d",
                 (int)door, (int)grid, (int)input, term->saved && term->scratch);
        nm_log(why);
        lw_terminal_destroy(term);
        return nullptr;
    }
    int64_t mapped = nm_map(term->grid, 1, GRID_VA, NOMAD_MAP_CACHE_DEFAULT);
    term->grid_mapped = mapped >= 0;
    if (term->grid_mapped) {
        mapped = nm_map(term->input, 1, INPUT_VA, NOMAD_MAP_CACHE_DEFAULT);
        term->input_mapped = mapped >= 0;
    }
    if (term->input_mapped) {
        mapped = nm_map(term->state, 1, STATE_VA, NOMAD_MAP_CACHE_DEFAULT);
        term->state_mapped = mapped >= 0;
    }
    if (!term->state_mapped) {
        char why[48];
        snprintf(why, sizeof why, "terminal: %s map failed (%d)",
                 !term->grid_mapped ? "grid" : !term->input_mapped ? "input" : "state", (int)mapped);
        nm_log(why);
        lw_terminal_destroy(term);
        return nullptr;
    }

    struct nm_term_grid_header header = {
        .magic = NM_TERM_GRID_MAGIC,
        .version = NM_TERM_VERSION,
        .cols = term->cols,
        .rows = term->rows,
        .capacity = GRID_CELLS,
        .epoch = term->epoch,
    };
    nm_term_grid_header_encode(&header, (uint8_t *)(uintptr_t)GRID_VA, 4096);
    uint64_t *ring = input64(0);
    memset(ring, 0, INPUT_DATA);
    ring[0] = INPUT_MAGIC;
    ring[1] = ((uint64_t)NM_TERM_INPUT_RING_ORDER << 32) | 1;
    ring[2] = INPUT_CAPACITY;
    /* The state frame (term v2): the openers own all but these words. */
    memset((void *)(uintptr_t)STATE_VA, 0, 4096);
    *state64(0) = NM_TERM_STATE_MAGIC;
    *(uint32_t *)(uintptr_t)(STATE_VA + 8) = (uint32_t)NM_TERM_VERSION;
    return term;
}

int64_t lw_terminal_sender(const struct lw_terminal *term) {
    /* MINT: the session's processes share it (each keeps a copy when it
     * hands one to a child). */
    return nomad_cap_mint(term->door, NOMAD_CAP_OWNED,
                          NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER | NOMAD_RIGHT_MINT, term->badge);
}

static int64_t frame_sender(uint64_t frame) {
    return nomad_cap_mint(frame, NOMAD_CAP_OWNED,
        NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
}

static int64_t send_frame(uint64_t reply, uint64_t word, uint64_t cap) {
    return nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, reply, NOMAD_CAP_REF, word, cap, NOMAD_CAP_REF, 0);
}

static void open_client(struct lw_terminal *term, uint64_t reply, uint64_t version) {
    nomad_cap_info_t info;
    if (nomad_cap_info(reply, NOMAD_CAP_REF, &info, sizeof info) < 0 ||
        info.object_type != NOMAD_KOBJ_CHANNEL || !(info.rights_kind & NOMAD_RIGHT_WRITE))
        return;
    if (version != 1 && version != NM_TERM_VERSION) {
        (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_TERM_E_VERSION);
        return;
    }
    /* Version 2 shares the session among its processes; version 1 is one
     * program's, and neither mixes with the other. */
    if (term->closed || (term->opened && (version == 1 || term->version == 1))) {
        (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_TERM_E_BUSY);
        return;
    }
    bool shared = version != 1;
    int64_t grid = frame_sender(term->grid);
    int64_t input = frame_sender(term->input);
    int64_t state = shared ? frame_sender(term->state) : 0;
    if (grid < 0 || input < 0 || state < 0) {
        if (grid >= 0)
            (void)nomad_cap_destroy((uint64_t)grid);
        if (input >= 0)
            (void)nomad_cap_destroy((uint64_t)input);
        if (state > 0)
            (void)nomad_cap_destroy((uint64_t)state);
        (void)nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_TERM_E_NO_MEMORY);
        return;
    }
    uint64_t geometry = term->cols | (uint64_t)term->rows << 16 | (uint64_t)term->epoch << 32;
    uint64_t features = NM_TERM_FEATURE_FOCUS | (shared ? NM_TERM_FEATURE_SHARED : 0);
    if (nomad_ipc_try_send(reply, NOMAD_CAP_REF, NM_TERM_OK) < 0 ||
        send_frame(reply, geometry, (uint64_t)grid) < 0) {
        (void)nomad_cap_destroy((uint64_t)grid);
        (void)nomad_cap_destroy((uint64_t)input);
        if (state > 0)
            (void)nomad_cap_destroy((uint64_t)state);
        return;
    }
    if (send_frame(reply, features, (uint64_t)input) < 0) {
        (void)nomad_cap_destroy((uint64_t)input);
        if (state > 0)
            (void)nomad_cap_destroy((uint64_t)state);
        /* A version 1 client holds a grid now and nothing else: done. A
         * shared session stays for its other processes. */
        if (!term->opened)
            term->closed = true;
        return;
    }
    if (shared && send_frame(reply, 0, (uint64_t)state) < 0) {
        (void)nomad_cap_destroy((uint64_t)state);
        return;
    }
    if (!term->opened) {
        term->opened = true;
        term->version = (unsigned)version;
        (void)event_push(term, &(struct nm_term_term_event){.kind = NM_TERM_EVENT_FOCUS, .value = 1});
    }
}

static void hangup(struct lw_terminal *term) {
    if (term->closed)
        return;
    if (term->opened) {
        (void)event_push(term, &(struct nm_term_term_event){.kind = NM_TERM_EVENT_FOCUS});
        (void)event_push(term, &(struct nm_term_term_event){.kind = NM_TERM_EVENT_HANGUP});
    }
    term->closed = true;
    __atomic_store_n((uint32_t *)(uintptr_t)(INPUT_VA + INPUT_CTL + 20), 1, __ATOMIC_RELEASE);
    __atomic_fetch_or(state64(48), NM_TERM_STATE_HANGUP, __ATOMIC_RELEASE);
    ring(term);
}

void lw_terminal_service(struct lw_terminal *term) {
    /* A noisy client cannot starve the seat or the renderer. */
    for (unsigned i = 0; i < 16; ++i) {
        uint64_t cap[2] = {0}, badge = 0;
        register uint64_t len __asm__("r10") = 2;
        uint64_t raw;
        __asm__ volatile("syscall" : "=a"(raw), "=d"(badge)
            : "a"((uint64_t)NOMAD_SYS_IPC_TRY_RECV), "D"(term->door), "S"((uint64_t)NOMAD_CAP_OWNED),
              "d"((uint64_t)(uintptr_t)cap), "r"(len) : "rcx", "r11", "memory");
        int64_t word = (int64_t)raw;
        if (word < 0)
            break;
        bool kept = false;
        if (badge == term->badge) {
            if (((uint64_t)word & 255) == NM_TERM_OP_OPEN && cap[0] == 1)
                open_client(term, cap[1], (uint64_t)word >> 8);
            if (word == NM_TERM_OP_SET_WAKE && cap[0] == 1)
                kept = add_wake(term, cap[1]);
            /* A shared session ends when the provider ends it. */
            if (word == NM_TERM_OP_CLOSE && cap[0] == 0 && term->version == 1)
                hangup(term);
        }
        if (cap[0] == 1 && !kept)
            (void)nomad_cap_destroy(cap[1]);
    }
}

/* The byte a key makes, as the client's key_bytes would, for the keys
 * a termios control character can be: -1 for the others. */
static int key_byte(const struct nm_term_term_event *event) {
    if (event->value != 1 && event->value != 2)
        return -1;
    if ((event->usage >> 16) != 7)
        return -1;
    uint32_t id = event->usage & 0xffff, cp = event->codepoint;
    if (id == 0x2a)
        return 0x7f;
    if (id == 0x29)
        return 0x1b;
    if (cp == 0 || cp > 0x7f)
        return -1;
    if (event->mods & NM_TERM_MOD_CTRL) {
        uint32_t c = cp >= 'a' && cp <= 'z' ? cp - 32 : cp;
        if (c >= '@' && c <= '_')
            return (int)(c & 0x1f);
        if (c == ' ')
            return 0;
        if (c == '?')
            return 0x7f;
    }
    return (int)cp;
}

/* ISIG at the terminal (ROADMAP Г3): the session's termios in the state
 * frame says which keys are signals; the foreground group gets them even
 * while it computes and reads nothing. */
int lw_terminal_key(struct lw_terminal *term, const struct nm_term_term_event *event, uint64_t *group) {
    if (!term->opened || term->closed)
        return 0;
    if (term->version != 1) {
        const uint8_t *st = (const uint8_t *)(uintptr_t)STATE_VA;
        uint32_t set = __atomic_load_n((const uint32_t *)(st + 56), __ATOMIC_ACQUIRE);
        uint32_t lflag = __atomic_load_n((const uint32_t *)(st + 64 + 12), __ATOMIC_RELAXED);
        uint64_t fg = __atomic_load_n(state64(32), __ATOMIC_ACQUIRE);
        int byte = key_byte(event);
        if (set && (lflag & 1u /* ISIG */) && fg != 0 && byte > 0) {
            static const struct {
                unsigned cc;
                int sig;
            } keys[] = {{0 /* VINTR */, 2}, {1 /* VQUIT */, 3}, {10 /* VSUSP */, 20}};
            for (size_t i = 0; i < sizeof keys / sizeof *keys; ++i) {
                uint8_t cc = __atomic_load_n(st + 64 + 17 + keys[i].cc, __ATOMIC_RELAXED);
                if (cc != 0 && cc == (uint8_t)byte) {
                    *group = fg;
                    return keys[i].sig;
                }
            }
        }
    }
    (void)event_push(term, event);
    return 0;
}

static uint64_t clean_cell(uint64_t word) {
    uint32_t cp = (uint32_t)word;
    if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
        cp = 0xfffd;
    uint32_t attr = (uint32_t)(word >> 32) & (uint32_t)NM_TERM_ATTR_MASK;
    attr &= (uint32_t)~(NM_TERM_ATTR_WIDE_TAIL | NM_TERM_ATTR_FG_RGB | NM_TERM_ATTR_BG_RGB);
    return cp | (uint64_t)attr << 32;
}

static bool snapshot(struct lw_terminal *term, uint64_t now) {
    __atomic_store_n(grid32(160), 0, __ATOMIC_SEQ_CST);
    uint64_t gen = __atomic_load_n(grid64(32), __ATOMIC_SEQ_CST);
    bool title_due = !term->last_title || now - term->last_title >= 100;
    if ((gen == term->generation && !(term->title_pending && title_due)) ||
        (gen & 1) || __atomic_load_n(grid32(48), __ATOMIC_RELAXED) != term->epoch)
        return false;
    uint64_t dirty[NM_TERM_ROWS_MAX / 64];
    for (size_t i = 0; i < sizeof dirty / sizeof *dirty; ++i) {
        dirty[i] = __atomic_exchange_n(grid64(128 + i * 8), 0, __ATOMIC_RELAXED);
        term->dirty[i] |= dirty[i];
    }
    for (uint32_t y = 0; y < term->rows; ++y) {
        if (!(term->dirty[y / 64] & (UINT64_C(1) << (y % 64))))
            continue;
        size_t row = (size_t)y * term->cols;
        for (size_t x = 0; x < term->cols; ++x) {
            uint64_t word = __atomic_load_n(grid64(NM_TERM_CELLS_OFFSET + 8 * (row + x)), __ATOMIC_RELAXED);
            term->scratch[row + x] = clean_cell(word);
        }
    }

    uint32_t cursor = __atomic_load_n(grid32(40), __ATOMIC_RELAXED);
    uint32_t flags = __atomic_load_n(grid32(44), __ATOMIC_RELAXED);
    uint32_t bell = __atomic_load_n(grid32(52), __ATOMIC_RELAXED);
    uint32_t title_gen = __atomic_load_n(grid32(56), __ATOMIC_RELAXED);
    size_t len = __atomic_load_n(grid32(60), __ATOMIC_RELAXED);
    char title[64];
    if (len > sizeof title)
        len = sizeof title;
    bool title_changed = title_gen != term->title_gen;
    bool title_ready = title_changed && title_due;
    if (title_ready)
        for (size_t i = 0; i < len; ++i) {
            uint8_t byte = __atomic_load_n((uint8_t *)(uintptr_t)(GRID_VA + 64 + i), __ATOMIC_RELAXED);
            title[i] = byte < 32 || byte == 127 ? ' ' : (char)byte;
        }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(grid64(32), __ATOMIC_SEQ_CST) != gen)
        return false;

    for (uint32_t y = 0; y < term->rows; ++y) {
        if (!(term->dirty[y / 64] & (UINT64_C(1) << (y % 64))))
            continue;
        size_t row = (size_t)y * term->cols;
        memcpy(term->saved + row, term->scratch + row, term->cols * sizeof *term->saved);
    }
    memset(term->dirty, 0, sizeof term->dirty);
    term->generation = gen;
    term->cursor = cursor;
    term->flags = flags;
    term->title_pending = title_changed && !title_ready;
    if (title_ready) {
        memcpy(term->title, title, len);
        term->title_len = len;
        term->title_gen = title_gen;
        term->last_title = now;
    }
    if (bell != term->bell) {
        term->bell = bell;
        if (!term->last_bell || now - term->last_bell >= 250)
            term->last_bell = now;
    }
    return true;
}

static uint32_t color(uint32_t index) {
    static const uint32_t palette[16] = {
        0x000000, 0xaa0000, 0x00aa00, 0xaa5500, 0x0000aa, 0xaa00aa, 0x00aaaa, 0xaaaaaa,
        0x555555, 0xff5555, 0x55ff55, 0xffff55, 0x5555ff, 0xff55ff, 0x55ffff, 0xffffff,
    };
    return palette[index & 15u];
}

static void draw_cell(struct gfx_surface *surface, int x, int y, uint64_t cell, bool blink, uint32_t cursor) {
    uint32_t cp = (uint32_t)cell, attr = (uint32_t)(cell >> 32);
    uint32_t index = attr & 255;
    uint32_t fg = attr & NM_TERM_ATTR_FG_DEFAULT ? lw_console_palette.fg[PAD_NORMAL] :
        color(index | (attr & NM_TERM_ATTR_BOLD ? 8 : 0));
    uint32_t bg = attr & NM_TERM_ATTR_BG_DEFAULT ? lw_console_palette.bg : color((attr >> 8) & 255);
    if ((attr & NM_TERM_ATTR_REVERSE) != 0) {
        uint32_t tmp = fg;
        fg = bg;
        bg = tmp;
    }
    if (attr & NM_TERM_ATTR_DIM)
        fg = (fg >> 1) & 0x7f7f7f;
    bool block = (cursor & NM_TERM_CURSOR_BLOCK) != 0;
    if (block) {
        uint32_t tmp = fg;
        fg = bg;
        bg = tmp == bg ? lw_console_palette.fg[PAD_STRONG] : tmp;
    }
    bool hidden = (attr & NM_TERM_ATTR_INVISIBLE) || ((attr & NM_TERM_ATTR_BLINK) && !blink);
    const uint8_t *glyph = cp && !hidden ? gfx_glyph(cp) : nullptr;
    if (cp && !hidden && !glyph)
        glyph = gfx_glyph('?');
    fg = gfx_pixel(surface, fg);
    bg = gfx_pixel(surface, bg);
    for (int dy = 0; dy < 16; ++dy) {
        unsigned bits = glyph ? glyph[dy] : 0;
        if (dy == 14 && !hidden && (attr & NM_TERM_ATTR_UNDERLINE))
            bits = 255;
        if (dy == 15 && (cursor & NM_TERM_CURSOR_UNDERLINE))
            bits = 255;
        if (cursor & NM_TERM_CURSOR_BAR)
            bits |= 0x80;
        uint32_t *pixels = surface->base + (size_t)(y + dy) * surface->pitch + (size_t)x;
        for (int dx = 0; dx < 8; ++dx)
            pixels[dx] = bits & (0x80u >> dx) ? fg : bg;
    }
}

int64_t lw_terminal_watch(struct lw_terminal *term, struct nm_waiter *w, uint64_t bit) {
    return nm_waiter_watch(w, term->door, 1, bit);
}

unsigned lw_terminal_next_ms(const struct lw_terminal *term) {
    uint64_t now = (uint64_t)nomad_time_now() / term->ticks_per_ms;
    unsigned next = (unsigned)(500 - now % 500); /* the blink's next edge */
    if (term->last_bell && now - term->last_bell < 100) {
        unsigned bell = (unsigned)(100 - (now - term->last_bell));
        if (bell < next)
            next = bell;
    }
    return next ? next : 1;
}

bool lw_terminal_draw(struct lw_terminal *term, struct gfx_surface *surface) {
    uint64_t now = (uint64_t)nomad_time_now() / term->ticks_per_ms;
    bool blink = (now / 500 & 1) != 0;
    bool bell = term->last_bell && now - term->last_bell < 100;
    bool changed = snapshot(term, now);
    if (!changed && !term->redraw && term->phase == blink && !bell)
        return false;
    term->redraw = bell;
    term->phase = blink;
    gfx_fill(surface, (struct gfx_rect){0, 0, surface->width, surface->height}, lw_console_palette.bg);
    gfx_fill(surface, (struct gfx_rect){0, 0, surface->width, TITLE_HEIGHT},
             bell ? lw_console_palette.rule : lw_console_palette.bg);
    gfx_text(surface, 0, 0, term->title, term->title_len, lw_console_palette.fg[PAD_NORMAL],
             GFX_TRANSPARENT, surface->width);
    for (uint32_t y = 0; y < term->rows; ++y) {
        for (uint32_t x = 0; x < term->cols; ++x) {
            uint32_t cursor = 0;
            if ((term->flags & NM_TERM_CURSOR_VISIBLE) && (x | y << 16) == term->cursor)
                cursor = term->flags;
            draw_cell(surface, (int)x * 8, TITLE_HEIGHT + (int)y * 16,
                      term->saved[y * term->cols + x], blink, cursor);
        }
    }
    return true;
}

void lw_terminal_destroy(struct lw_terminal *term) {
    if (!term)
        return;
    if (term->opened && !term->closed)
        hangup(term);
    for (size_t i = 0; i < NM_TERM_WAKES_MAX; ++i)
        if (term->wakes[i])
            (void)nomad_cap_destroy(term->wakes[i]);
    if (term->door) {
        (void)nomad_ipc_channel_close(term->door, NOMAD_CAP_OWNED);
        (void)nomad_cap_revoke(term->door);
        (void)nomad_cap_destroy_owned(term->door);
    }
    if (term->grid) {
        if (term->grid_mapped)
            nm_unmap(GRID_VA, GRID_LEN);
        (void)nomad_cap_revoke(term->grid);
        (void)nomad_cap_destroy_owned(term->grid);
    }
    if (term->input) {
        if (term->input_mapped)
            nm_unmap(INPUT_VA, INPUT_LEN);
        (void)nomad_cap_revoke(term->input);
        (void)nomad_cap_destroy_owned(term->input);
    }
    if (term->state) {
        if (term->state_mapped)
            nm_unmap(STATE_VA, STATE_LEN);
        (void)nomad_cap_revoke(term->state);
        (void)nomad_cap_destroy_owned(term->state);
    }
    free(term->saved);
    free(term->scratch);
    free(term);
}
