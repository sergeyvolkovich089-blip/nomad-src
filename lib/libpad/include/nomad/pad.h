/* nomad/pad.h: output for native programs, as records rather than bytes.
 *
 * A program says what it shows (a line of text in a style, a table)
 * and never how. Two places draw it:
 *
 *   - the console (lwsyslogin, later srv-dm) draws records on the
 *     framebuffer with real graphics: rules, frames and fills are pixels
 *     (pad_draw_* below, the console's own renderer);
 *   - without a console pad the program prints plain text itself
 *     (pad_open_text): columns padded with spaces, no escape codes.
 *
 * There are no control sequences in either path, so output cannot
 * inject anything into the console. A program launched with a pad
 * session (include/proto/pad.nidl) sends its records to the console over a
 * shared ring (nomad/padwire.h, nomad/padconsole.h); the program's
 * code is the same in every case.
 *
 *     struct pad p;
 *     pad_open_text(&p, sink);
 *     pad_table_begin(&p, 2, (const char *[]){"NAME", "SIZE"});
 *     pad_table_align(&p, 1, PAD_RIGHT);
 *     pad_table_row(&p, (const char *[]){"boot.cfg", "512"});
 *     pad_table_end(&p);
 *     pad_close(&p);
 *
 * ISO C only; tables are buffered on the heap until pad_table_end. */
#ifndef NOMAD_PAD_H
#define NOMAD_PAD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Styles are ids; the console's palette gives them colors. */
enum pad_style {
    PAD_NORMAL,
    PAD_DIM,
    PAD_STRONG,
    PAD_ERROR,
    PAD_OK,
    PAD_STYLE_COUNT,
};

enum pad_align {
    PAD_LEFT,
    PAD_RIGHT,
};

#define PAD_MAX_COLS 16

/* Where plain text goes: the program's console log or serial. */
struct pad_sink {
    void (*write)(void *ctx, const char *s, size_t n);
    void *ctx;
};

/* A table record. Row 0 is the header; cells are row-major, owned. */
struct pad_table {
    int cols, rows, cap_rows;
    char **cells;
    unsigned char align[PAD_MAX_COLS];
};

/* The cell at (row, col), never NULL for a row that exists. */
const char *pad_table_cell(const struct pad_table *t, int row, int col);

enum pad_backend {
    PAD_BACKEND_TEXT,
    PAD_BACKEND_RECORDS, /* records handed over whole (the console draws them) */
    PAD_BACKEND_WIRE,    /* records on a shared ring (nomad/padwire.h) */
};

/* Whole records for a renderer in the same process (the console). The
 * table is only valid during the call. */
struct pad_records {
    void (*text)(void *ctx, enum pad_style style, const char *line);
    void (*table)(void *ctx, const struct pad_table *t);
    void *ctx;
};

/* A mapped ring frame of include/proto/pad.nidl: the RingHeader at `base`,
 * records at base + NM_PAD_DATA_OFFSET, `capacity` bytes of them. */
struct pad_ring {
    unsigned char *base;
    uint32_t capacity;
};

/* How the wire backend wakes the consumer and waits for room. */
struct pad_wire_io {
    void (*kick)(void *ctx);
    /* The ring is full at `stalled_tail` — the tail the failed write
     * saw. Wait until the consumer has made room for THAT write: any
     * tail past `stalled_tail` is room, even when it moved before this
     * call looked. False gives up (the record is lost, the pad's error
     * set). */
    bool (*wait)(void *ctx, uint64_t stalled_tail);
    void *ctx;
    /* Around the records of one text or table, when several threads may
     * write; null when one does. */
    void (*lock)(void *ctx, bool on);
};

struct pad {
    enum pad_backend backend;
    struct pad_sink sink;
    struct pad_records records;
    struct pad_ring ring;   /* PAD_BACKEND_WIRE */
    struct pad_wire_io io;  /* PAD_BACKEND_WIRE */
    bool closed;            /* the wire's reader went away: output is dropped */
    struct pad_table *table; /* the table being built, or NULL */
    int error;               /* sticky: a record was lost (no memory) */
};

/* Plain-text output to `sink`. */
void pad_open_text(struct pad *p, struct pad_sink sink);

/* Records output to `r` (styles and tables kept). */
void pad_open_records(struct pad *p, struct pad_records r);

/* One line of text, printf-formatted. The line must not hold a newline;
 * one does not end the record, it is shown as a space. */
void pad_text(struct pad *p, enum pad_style style, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 3, 4)))
#endif
    ;

/* A table: begin with the header, add rows, end to show it. Returns 0,
 * or -1 (bad column count, a table already open, no memory). */
int pad_table_begin(struct pad *p, int cols, const char *const head[]);
void pad_table_align(struct pad *p, int col, enum pad_align align);
int pad_table_row(struct pad *p, const char *const cells[]);
int pad_table_end(struct pad *p);

/* Ends output; drops a table left open. Returns p->error ? -1 : 0. */
int pad_close(struct pad *p);

/* --- Renderers, shared by the program side and the console ---------- */

/* The width of a UTF-8 string in cells (one cell per code point). */
size_t pad_width(const char *s);

/* Plain text: header, a rule of '-', rows; columns two spaces apart. */
void pad_render_table_text(const struct pad_table *t, struct pad_sink *out);

struct gfx_surface;

/* Colors of the graphic renderer, 0xRRGGBB. */
struct pad_palette {
    unsigned long bg;
    unsigned long fg[PAD_STYLE_COUNT];
    unsigned long rule;    /* table lines */
    unsigned long head_bg; /* the header row's fill */
    unsigned long head_fg;
    unsigned long body_bg; /* the body rows' fill, PAD_COLOR_NONE: none */
    unsigned long body_fg; /* the body text, PAD_COLOR_NONE: fg[PAD_NORMAL] */
    unsigned long shadow;  /* a drop shadow under the table, or PAD_COLOR_NONE */
};

#define PAD_COLOR_NONE 0xFF000000ul
#define PAD_SHADOW 4 /* the drop shadow's offset in pixels */

extern const struct pad_palette pad_palette_default;

/* Draws at (x, y) within max_w pixels; returns the height drawn (a
 * table's shadow included). */
int pad_draw_text(struct gfx_surface *s, int x, int y, int max_w, enum pad_style style, const char *text,
                  const struct pad_palette *pal);
int pad_draw_table(struct gfx_surface *s, int x, int y, int max_w, const struct pad_table *t,
                   const struct pad_palette *pal);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_PAD_H */
