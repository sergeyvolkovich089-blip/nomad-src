#include "visual.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILE_LIMIT (1024 * 1024)
#define GUTTER 8

struct editor {
    const char *path;
    char *text;
    size_t len, cap, pos;
    size_t top;
    int left, goal;
    bool exists, dirty, crlf, confirm_quit;
    struct stat disk;
    char status[96];
};

static bool reserve(struct editor *ed, size_t len) {
    if (len > FILE_LIMIT + 1) {
        errno = EFBIG;
        return false;
    }
    if (len <= ed->cap)
        return true;
    size_t cap = ed->cap ? ed->cap : 4096;
    while (cap < len)
        cap = cap >= FILE_LIMIT ? FILE_LIMIT + 1 : cap * 2;
    char *text = realloc(ed->text, cap);
    if (!text)
        return false;
    ed->text = text;
    ed->cap = cap;
    return true;
}

static bool load_file(struct editor *ed) {
    if (stat(ed->path, &ed->disk) < 0)
        return errno == ENOENT && reserve(ed, 1);
    if (!S_ISREG(ed->disk.st_mode)) {
        errno = EINVAL;
        return false;
    }
    int fd = open(ed->path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return false;
    bool ok = false;
    if (fstat(fd, &ed->disk) < 0)
        goto done;
    if (!S_ISREG(ed->disk.st_mode)) {
        errno = EINVAL;
        goto done;
    }
    for (;;) {
        if (!reserve(ed, ed->len + 1))
            goto done;
        ssize_t n = read(fd, ed->text + ed->len, ed->cap - ed->len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            goto done;
        if (n == 0)
            break;
        if (memchr(ed->text + ed->len, 0, (size_t)n)) {
            errno = EILSEQ;
            goto done;
        }
        ed->len += (size_t)n;
    }
    const char *newline = memchr(ed->text, '\n', ed->len);
    ed->crlf = newline && newline > ed->text && newline[-1] == '\r';
    ok = ed->exists = true;
done:
    {
        int error = errno;
        close(fd);
        errno = error;
    }
    return ok;
}

static int store_file(struct editor *ed) {
    // Update the data stream in place so the inode, ACL and Nomad forks
    // stay attached to the file. Delay truncation until the writes succeed.
    int flags = O_WRONLY | O_NONBLOCK;
    int fd = ed->exists ? open(ed->path, flags) : open(ed->path, flags | O_CREAT | O_EXCL, 0666);
    if (fd < 0)
        return errno;
    struct stat current;
    int error = 0;
    if (fstat(fd, &current) < 0)
        error = errno;
    else if (!S_ISREG(current.st_mode) ||
             (ed->exists && (current.st_ino != ed->disk.st_ino || current.st_dev != ed->disk.st_dev ||
                             current.st_size != ed->disk.st_size ||
                             current.st_mtim.tv_sec != ed->disk.st_mtim.tv_sec ||
                             current.st_mtim.tv_nsec != ed->disk.st_mtim.tv_nsec)))
        error = EBUSY;
    if (!error) {
        ed->disk = current;
        ed->exists = true;
        for (size_t off = 0; off < ed->len;) {
            ssize_t n = write(fd, ed->text + off, ed->len - off);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0) {
                error = n < 0 ? errno : EIO;
                break;
            }
            off += (size_t)n;
        }
        if (!error && (off_t)ed->len < current.st_size && ftruncate(fd, (off_t)ed->len) < 0)
            error = errno;
        if (fstat(fd, &current) == 0)
            ed->disk = current;
    }
    if (close(fd) < 0 && !error)
        error = errno;
    return error;
}

static size_t line_start(const struct editor *ed, size_t pos) {
    while (pos && ed->text[pos - 1] != '\n')
        --pos;
    return pos;
}

static size_t line_end(const struct editor *ed, size_t pos) {
    const char *end = memchr(ed->text + pos, '\n', ed->len - pos);
    if (!end)
        return ed->len;
    return (size_t)(end - ed->text) - (end > ed->text + pos && end[-1] == '\r');
}

static size_t next_line(const struct editor *ed, size_t pos) {
    const char *end = memchr(ed->text + pos, '\n', ed->len - pos);
    return end ? (size_t)(end - ed->text) + 1 : ed->len + 1;
}

static size_t glyph_next(const struct editor *ed, size_t pos) {
    if (pos == ed->len)
        return pos;
    if (ed->len - pos >= 2 && ed->text[pos] == '\r' && ed->text[pos + 1] == '\n')
        return pos + 2;
    unsigned cp;
    return pos + visual_decode(ed->text + pos, ed->len - pos, &cp);
}

static size_t glyph_prev(const struct editor *ed, size_t pos) {
    if (!pos)
        return 0;
    if (pos >= 2 && ed->text[pos - 2] == '\r' && ed->text[pos - 1] == '\n')
        return pos - 2;
    size_t prev = pos - 1;
    while (prev && pos - prev < 4 && ((unsigned char)ed->text[prev] & 0xc0) == 0x80)
        --prev;
    return glyph_next(ed, prev) == pos ? prev : pos - 1;
}

static int column(const struct editor *ed, size_t start, size_t end) {
    int col = 0;
    while (start < end) {
        unsigned cp;
        start += visual_decode(ed->text + start, end - start, &cp);
        col += visual_width(cp, col);
    }
    return col;
}

static void vertical(struct editor *ed, int count) {
    size_t start = line_start(ed, ed->pos);
    if (ed->goal < 0)
        ed->goal = column(ed, start, ed->pos);
    while (count < 0 && start) {
        start = line_start(ed, start - 1);
        ++count;
    }
    while (count > 0) {
        size_t next = next_line(ed, start);
        if (next > ed->len)
            break;
        start = next;
        --count;
    }
    const size_t end = line_end(ed, start);
    int col = 0;
    while (start < end && col < ed->goal) {
        unsigned cp;
        size_t n = visual_decode(ed->text + start, end - start, &cp);
        int width = visual_width(cp, col);
        if (col + width > ed->goal)
            break;
        start += n;
        col += width;
    }
    ed->pos = start;
}

static void edit_range(struct editor *ed, size_t start, size_t end, const char *bytes, size_t n) {
    size_t len = ed->len - (end - start) + n;
    if (start == end && !n)
        return;
    if (!reserve(ed, len)) {
        snprintf(ed->status, sizeof ed->status, "Edit failed: %s", strerror(errno));
        return;
    }
    memmove(ed->text + start + n, ed->text + end, ed->len - end);
    if (n)
        memcpy(ed->text + start, bytes, n);
    ed->pos = start + n;
    // Inserting or removing bytes can join a CR and LF across the edit.
    if (ed->pos && ed->pos < len && ed->text[ed->pos - 1] == '\r' && ed->text[ed->pos] == '\n')
        ++ed->pos;
    ed->len = len;
    ed->dirty = true;
}

static void draw(struct editor *ed, int rows, int cols) {
    int height = rows - 3, width = cols - GUTTER;
    size_t start = line_start(ed, ed->pos);
    if (ed->top > ed->len)
        ed->top = ed->len;
    ed->top = line_start(ed, ed->top);
    if (ed->top > start)
        ed->top = start;
    int cursor_row = 0;
    for (size_t pos = ed->top; pos < start; pos = next_line(ed, pos))
        ++cursor_row;
    while (cursor_row >= height) {
        ed->top = next_line(ed, ed->top);
        --cursor_row;
    }
    size_t top_line = 1;
    for (size_t i = 0; i < ed->top; ++i)
        top_line += ed->text[i] == '\n';
    int cursor_col = column(ed, start, ed->pos);
    if (cursor_col < ed->left)
        ed->left = cursor_col;
    if (cursor_col >= ed->left + width)
        ed->left = cursor_col - width + 1;

    fputs("\033[?25l", stdout);
    visual_row(1, VIS_TITLE);
    fputs(" visuedit  ", stdout);
    if (ed->dirty)
        fputs("* ", stdout);
    visual_text(ed->path, cols - (ed->dirty ? 13 : 11));
    size_t pos = ed->top;
    for (int row = 0; row < height; ++row) {
        visual_row(row + 2, VIS_BODY);
        if (pos > ed->len)
            continue;
        fputs(VIS_DIM, stdout);
        printf("%6zu  ", top_line + (size_t)row);
        fputs(VIS_BODY, stdout);
        size_t end = line_end(ed, pos);
        int col = 0;
        for (size_t i = pos; i < end && col < ed->left + width;) {
            unsigned cp;
            size_t n = visual_decode(ed->text + i, end - i, &cp);
            int cells = visual_width(cp, col);
            if (col >= ed->left && col + cells <= ed->left + width)
                visual_glyph(ed->text + i, n, cp, cells);
            else if (col < ed->left && col + cells > ed->left)
                printf("%*s", col + cells - ed->left, "");
            col += cells;
            i += n;
        }
        pos = next_line(ed, end);
    }
    char location[96];
    snprintf(location, sizeof location, " Ln %zu  Col %d  %s",
             top_line + (size_t)cursor_row, cursor_col + 1, ed->crlf ? "CRLF" : "LF");
    visual_row(rows - 1, VIS_DIM);
    visual_text(ed->status[0] ? ed->status : location, cols);
    visual_row(rows, VIS_STATUS);
    visual_text(" ^S Save   ^Q Quit", cols);
    visual_cursor(cursor_row + 2, GUTTER + cursor_col - ed->left + 1);
    fputs("\033[?25h", stdout);
    fflush(stdout);
}

static bool handle_key(struct editor *ed, int key, int page) {
    if (key == 17 || key == 3) {
        if (!ed->dirty || ed->confirm_quit)
            return false;
        ed->confirm_quit = true;
        strcpy(ed->status, "Unsaved changes. Press Ctrl+Q again to discard.");
        return true;
    }
    ed->confirm_quit = false;
    ed->status[0] = 0;
    switch (key) {
    case VIS_UP: case VIS_DOWN: case VIS_PAGE_UP: case VIS_PAGE_DOWN:
        vertical(ed, key == VIS_UP ? -1 : key == VIS_DOWN ? 1 : key == VIS_PAGE_UP ? -page : page);
        return true;
    }
    ed->goal = -1;
    switch (key) {
    case 19: {
        int error = ed->exists && !ed->dirty ? 0 : store_file(ed);
        if (error)
            snprintf(ed->status, sizeof ed->status, "Save failed: %s", strerror(error));
        else {
            ed->dirty = false;
            snprintf(ed->status, sizeof ed->status, "Saved %zu bytes", ed->len);
        }
        break;
    }
    case VIS_LEFT: ed->pos = glyph_prev(ed, ed->pos); break;
    case VIS_RIGHT: ed->pos = glyph_next(ed, ed->pos); break;
    case VIS_HOME: ed->pos = line_start(ed, ed->pos); break;
    case VIS_END: ed->pos = line_end(ed, ed->pos); break;
    case 8: case 127: edit_range(ed, glyph_prev(ed, ed->pos), ed->pos, nullptr, 0); break;
    case VIS_DELETE: edit_range(ed, ed->pos, glyph_next(ed, ed->pos), nullptr, 0); break;
    case '\r': case '\n':
        edit_range(ed, ed->pos, ed->pos, ed->crlf ? "\r\n" : "\n", ed->crlf ? 2 : 1);
        break;
    default:
        if (key == '\t' || (key >= 32 && key <= 0x10ffff && (key < 127 || key >= 160))) {
            char bytes[4];
            size_t n = visual_encode((unsigned)key, bytes);
            edit_range(ed, ed->pos, ed->pos, bytes, n);
        }
        break;
    }
    return true;
}

int main(int argc, char **argv) {
    if (argc != 2 || !strcmp(argv[1], "--help")) {
        puts("usage: visuedit FILE");
        return argc == 2 ? 0 : 2;
    }
    struct editor ed = {.path = argv[1], .goal = -1};
    if (!load_file(&ed)) {
        fprintf(stderr, "visuedit: %s: %s\n", ed.path, strerror(errno));
        free(ed.text);
        return 1;
    }
    if (!visual_open()) {
        fputs("visuedit: a terminal is required\n", stderr);
        free(ed.text);
        return 1;
    }
    if (!ed.exists)
        strcpy(ed.status, "New file");
    int result = 0;
    int drawn_rows = 0, drawn_cols = 0;
    bool redraw = true;
    for (;;) {
        int rows, cols;
        visual_size(&rows, &cols);
        if (redraw || rows != drawn_rows || cols != drawn_cols) {
            if (rows < 5 || cols < 24) {
                fputs("\033[?25l\033[2J", stdout);
                visual_row(1, VIS_TITLE);
                visual_text("visuedit: need 24x5; ^Q Quit", cols);
                fflush(stdout);
            } else {
                draw(&ed, rows, cols);
            }
            drawn_rows = rows;
            drawn_cols = cols;
        }
        int key = visual_key(250);
        if (key == VIS_EOF || ferror(stdout)) {
            result = ed.dirty || ferror(stdout);
            break;
        }
        if (key != VIS_TIMEOUT && !handle_key(&ed, key, rows >= 5 ? rows - 3 : 1))
            break;
        redraw = key != VIS_TIMEOUT;
    }
    visual_close();
    free(ed.text);
    return result;
}
