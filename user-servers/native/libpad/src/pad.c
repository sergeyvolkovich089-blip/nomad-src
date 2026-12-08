/* libpad: the program side (record builders) and the plain-text renderer. */
#include <nomad/gfx.h>
#include <nomad/pad.h>
#include <nomad/padwire.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char EMPTY[] = "";

size_t pad_width(const char *s) {
    return gfx_utf8_cells(s, strlen(s));
}

static void put(struct pad_sink *out, const char *s, size_t n) {
    if (n)
        out->write(out->ctx, s, n);
}

static void put_spaces(struct pad_sink *out, size_t n) {
    static const char sp[] = "                                ";
    while (n) {
        size_t k = n < sizeof sp - 1 ? n : sizeof sp - 1;
        put(out, sp, k);
        n -= k;
    }
}

const char *pad_table_cell(const struct pad_table *t, int row, int col) {
    if (row < 0 || row >= t->rows || col < 0 || col >= t->cols)
        return EMPTY;
    const char *c = t->cells[(size_t)row * (size_t)t->cols + (size_t)col];
    return c ? c : EMPTY;
}

static void table_free(struct pad_table *t) {
    if (!t)
        return;
    for (size_t i = 0; i < (size_t)t->rows * (size_t)t->cols; i++)
        free(t->cells[i]);
    free(t->cells);
    free(t);
}

/* Copies a cell, turning control characters into spaces: a record holds
 * no control bytes, whoever renders it. */
static char *cell_dup(const char *s) {
    if (!s)
        s = EMPTY;
    size_t n = strlen(s);
    char *c = malloc(n + 1);
    if (!c)
        return nullptr;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        c[i] = (ch < 0x20 || ch == 0x7F) ? ' ' : s[i];
    }
    c[n] = 0;
    return c;
}

static int table_push(struct pad_table *t, const char *const cells[]) {
    if (t->rows == t->cap_rows) {
        int cap = t->cap_rows ? t->cap_rows * 2 : 8;
        char **grown = realloc(t->cells, (size_t)cap * (size_t)t->cols * sizeof *grown);
        if (!grown)
            return -1;
        t->cells = grown;
        t->cap_rows = cap;
    }
    char **row = t->cells + (size_t)t->rows * (size_t)t->cols;
    for (int c = 0; c < t->cols; c++) {
        row[c] = cell_dup(cells[c]);
        if (!row[c]) {
            while (c--)
                free(row[c]);
            return -1;
        }
    }
    t->rows++;
    return 0;
}

void pad_render_table_text(const struct pad_table *t, struct pad_sink *out) {
    size_t w[PAD_MAX_COLS] = {0};
    for (int r = 0; r < t->rows; r++)
        for (int c = 0; c < t->cols; c++) {
            size_t n = pad_width(pad_table_cell(t, r, c));
            if (n > w[c])
                w[c] = n;
        }
    for (int r = 0; r < t->rows; r++) {
        for (int c = 0; c < t->cols; c++) {
            const char *cell = pad_table_cell(t, r, c);
            size_t pad = w[c] - pad_width(cell);
            bool last = c == t->cols - 1;
            if (c)
                put(out, "  ", 2);
            if (t->align[c] == PAD_RIGHT)
                put_spaces(out, pad);
            put(out, cell, strlen(cell));
            if (t->align[c] != PAD_RIGHT && !last)
                put_spaces(out, pad);
        }
        put(out, "\n", 1);
        if (r == 0) {
            size_t total = 0;
            for (int c = 0; c < t->cols; c++)
                total += w[c] + (c ? 2 : 0);
            for (size_t i = 0; i < total; i++)
                put(out, "-", 1);
            put(out, "\n", 1);
        }
    }
}

void pad_open_text(struct pad *p, struct pad_sink sink) {
    *p = (struct pad){.backend = PAD_BACKEND_TEXT, .sink = sink};
}

void pad_open_records(struct pad *p, struct pad_records r) {
    *p = (struct pad){.backend = PAD_BACKEND_RECORDS, .records = r};
}

void pad_text(struct pad *p, enum pad_style style, const char *fmt, ...) {
    char small[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(small, sizeof small, fmt, ap);
    va_end(ap);
    if (n < 0) {
        p->error = 1;
        return;
    }
    char *line = small;
    if ((size_t)n >= sizeof small) {
        line = malloc((size_t)n + 1);
        if (!line) {
            p->error = 1;
            return;
        }
        va_start(ap, fmt);
        vsnprintf(line, (size_t)n + 1, fmt, ap);
        va_end(ap);
    }
    for (int i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)line[i];
        if (ch < 0x20 || ch == 0x7F)
            line[i] = ' ';
    }
    if (p->backend == PAD_BACKEND_RECORDS) {
        if (p->records.text)
            p->records.text(p->records.ctx, style, line);
    } else if (p->backend == PAD_BACKEND_WIRE) {
        pad__wire_text(p, style, line, (size_t)n);
    } else {
        put(&p->sink, line, (size_t)n);
        put(&p->sink, "\n", 1);
    }
    if (line != small)
        free(line);
}

int pad_table_begin(struct pad *p, int cols, const char *const head[]) {
    if (p->table || cols < 1 || cols > PAD_MAX_COLS)
        return -1;
    struct pad_table *t = calloc(1, sizeof *t);
    if (!t) {
        p->error = 1;
        return -1;
    }
    t->cols = cols;
    if (table_push(t, head) != 0) {
        table_free(t);
        p->error = 1;
        return -1;
    }
    p->table = t;
    return 0;
}

void pad_table_align(struct pad *p, int col, enum pad_align align) {
    if (p->table && col >= 0 && col < p->table->cols)
        p->table->align[col] = (unsigned char)align;
}

int pad_table_row(struct pad *p, const char *const cells[]) {
    if (!p->table)
        return -1;
    if (table_push(p->table, cells) != 0) {
        p->error = 1;
        return -1;
    }
    return 0;
}

int pad_table_end(struct pad *p) {
    struct pad_table *t = p->table;
    if (!t)
        return -1;
    p->table = nullptr;
    if (p->backend == PAD_BACKEND_RECORDS) {
        if (p->records.table)
            p->records.table(p->records.ctx, t);
    } else if (p->backend == PAD_BACKEND_WIRE) {
        pad__wire_table(p, t);
    } else {
        pad_render_table_text(t, &p->sink);
    }
    table_free(t);
    return 0;
}

int pad_close(struct pad *p) {
    table_free(p->table);
    p->table = nullptr;
    return p->error ? -1 : 0;
}
