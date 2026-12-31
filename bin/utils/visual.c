#include "visual.h"

#include <errno.h>
#include <nomad/gfx.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

static struct termios saved;

bool visual_open(void) {
    if (!isatty(STDOUT_FILENO) || tcgetattr(STDIN_FILENO, &saved) < 0)
        return false;
    struct termios raw = saved;
    raw.c_iflag = 0;
    raw.c_oflag = 0;
    raw.c_lflag = 0;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) < 0)
        return false;
    fputs("\033[?1049h\033[?25l", stdout);
    return true;
}

void visual_close(void) {
    fputs("\033[0m\033[?25h\033[?1049l", stdout);
    fflush(stdout);
    tcsetattr(STDIN_FILENO, TCSANOW, &saved);
}

void visual_size(int *rows, int *cols) {
    struct winsize ws = {0};
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws);
    *rows = ws.ws_row ? ws.ws_row : 24;
    *cols = ws.ws_col ? ws.ws_col : 80;
}

static int read_byte(int timeout_ms) {
    struct pollfd fd = {.fd = STDIN_FILENO, .events = POLLIN};
    int ready = poll(&fd, 1, timeout_ms);
    if (ready <= 0)
        return ready == 0 || errno == EINTR ? VIS_TIMEOUT : VIS_EOF;
    unsigned char byte;
    ssize_t n = read(STDIN_FILENO, &byte, 1);
    if (n == 1)
        return byte;
    return n < 0 && (errno == EINTR || errno == EAGAIN) ? VIS_TIMEOUT : VIS_EOF;
}

static int escape_key(void) {
    int prefix = read_byte(40);
    if (prefix != '[' && prefix != 'O')
        return 27;
    unsigned param = 0;
    for (int i = 0; i < 16; ++i) {
        int ch = read_byte(40);
        switch (ch) {
        case 'A': return VIS_UP;
        case 'B': return VIS_DOWN;
        case 'C': return VIS_RIGHT;
        case 'D': return VIS_LEFT;
        case 'H': return VIS_HOME;
        case 'F': return VIS_END;
        case '~':
            switch (param) {
            case 1: case 7: return VIS_HOME;
            case 4: case 8: return VIS_END;
            case 3: return VIS_DELETE;
            case 5: return VIS_PAGE_UP;
            case 6: return VIS_PAGE_DOWN;
            default: return 0;
            }
        default:
            if (ch < 32 || ch >= 64)
                return 0;
            if (ch >= '0' && ch <= '9' && param < 100)
                param = param * 10 + (unsigned)(ch - '0');
            break;
        }
    }
    return 0;
}

static size_t utf8_size(unsigned first) {
    if (first < 0x80) return 1;
    if (first >= 0xc2 && first <= 0xdf) return 2;
    if (first >= 0xe0 && first <= 0xef) return 3;
    if (first >= 0xf0 && first <= 0xf4) return 4;
    return 0;
}

size_t visual_decode(const char *text, size_t len, unsigned *cp) {
    const char *next = text;
    *cp = gfx_utf8_next(&next, text + len);
    return (size_t)(next - text);
}

size_t visual_encode(unsigned cp, char bytes[4]) {
    if (cp < 0x80) {
        bytes[0] = (char)cp;
        return 1;
    }
    size_t size = cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    for (size_t i = size - 1; i > 0; --i) {
        bytes[i] = (char)(0x80 | (cp & 0x3f));
        cp >>= 6;
    }
    static const unsigned prefixes[] = {0, 0, 0xc0, 0xe0, 0xf0};
    bytes[0] = (char)(prefixes[size] | cp);
    return size;
}

int visual_key(int timeout_ms) {
    int key = read_byte(timeout_ms);
    if (key == 27)
        return escape_key();
    if (key < 0x80)
        return key;
    char bytes[4] = {(char)key};
    size_t size = utf8_size((unsigned)key);
    if (!size)
        return 0;
    for (size_t i = 1; i < size; ++i) {
        int next = read_byte(40);
        if (next < 0)
            return 0;
        bytes[i] = (char)next;
    }
    unsigned cp;
    return visual_decode(bytes, size, &cp) == size ? (int)cp : 0;
}

void visual_row(int row, const char *style) {
    printf("\033[%d;1H%s\033[2K", row, style);
}

void visual_cursor(int row, int col) {
    printf("\033[%d;%dH", row, col);
}

int visual_width(unsigned cp, int col) {
    // lwsyslogin advertises a one-cell glyph grid.
    return cp == '\t' ? 4 - col % 4 : 1;
}

void visual_glyph(const char *bytes, size_t len, unsigned cp, int width) {
    if (cp == '\t')
        printf("%*s", width, "");
    else if (cp < 32 || (cp >= 127 && cp < 160) || (cp == 0xfffd && len == 1))
        putchar('.');
    else
        fwrite(bytes, 1, len, stdout);
}

void visual_text(const char *text, int cols) {
    int col = 0;
    for (size_t len = strlen(text); len && col < cols;) {
        unsigned cp;
        size_t n = visual_decode(text, len, &cp);
        int width = visual_width(cp, col);
        if (width > cols - col)
            break;
        visual_glyph(text, n, cp, width);
        col += width;
        text += n;
        len -= n;
    }
}
