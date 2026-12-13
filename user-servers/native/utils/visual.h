#ifndef NOMAD_VISUAL_H
#define NOMAD_VISUAL_H

#include <stdbool.h>
#include <stddef.h>

#define VIS_TITLE "\033[1;97;44m"
#define VIS_BODY "\033[0;37;40m"
#define VIS_DIM "\033[0;36;40m"
#define VIS_STATUS "\033[0;97;44m"

enum visual_key {
    VIS_EOF = -2, VIS_TIMEOUT = -1,
    VIS_UP = 0x110000, VIS_DOWN, VIS_LEFT, VIS_RIGHT,
    VIS_HOME, VIS_END, VIS_PAGE_UP, VIS_PAGE_DOWN, VIS_DELETE,
};

bool visual_open(void);
void visual_close(void);
void visual_size(int *rows, int *cols);
int visual_key(int timeout_ms);
void visual_row(int row, const char *style);
void visual_cursor(int row, int col);
size_t visual_decode(const char *text, size_t len, unsigned *cp);
size_t visual_encode(unsigned cp, char bytes[4]);
int visual_width(unsigned cp, int col);
void visual_glyph(const char *bytes, size_t len, unsigned cp, int width);
void visual_text(const char *text, int cols);

int vistaskmgr(int argc, char **argv);

#endif
