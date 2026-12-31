/* Host demo: draws the lwsyslogin screen and a pad table into PPM images
 * so the look can be checked without a stand.
 *
 *     tests/native/host-test.sh demo OUT_DIR */
#include <nomad/gfx.h>
#include <nomad/pad.h>

#include "../../sbin/desklogin/src/view.h"
#include "../../sbin/lwsyslogin/src/login.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { W = 800, H = 600 };
static uint32_t px[W * H];

static int save(const char *dir, const char *name) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s.ppm", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    fprintf(f, "P6\n%d %d\n255\n", W, H);
    for (size_t i = 0; i < (size_t)W * H; i++) {
        unsigned char rgb[3] = {(unsigned char)(px[i] >> 16), (unsigned char)(px[i] >> 8), (unsigned char)px[i]};
        fwrite(rgb, 1, 3, f);
    }
    fclose(f);
    printf("%s\n", path);
    return 0;
}

static void type(struct lw_login *l, const char *s) {
    const char *p = s, *end = s + strlen(s);
    while (p < end)
        lw_login_key(l, LW_KEY_CHAR, gfx_utf8_next(&p, end));
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : ".";
    struct gfx_surface s = {px, W, W, H, GFX_FMT_XRGB8888};
    const struct lw_clock clock = {2026, 8, 12, 5, 27};

    struct lw_login l;
    lw_login_init(&l);
    type(&l, "sergey");
    lw_draw_screen(&s, &l, &clock);
    save(dir, "login-1");

    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "secret");
    lw_draw_screen(&s, &l, &clock);
    save(dir, "login-2");

    lw_login_key(&l, LW_KEY_ENTER, 0);
    lw_login_wipe(&l);
    lw_login_result(&l, false);
    lw_draw_screen(&s, &l, &clock);
    save(dir, "login-3");

    /* The desktop's login. */
    struct dl_view v = {.page = DL_LOGIN, .form = &l, .clock = clock, .user = "sergey", .chosen = DL_LOCK};
    lw_login_init(&l);
    type(&l, "sergey");
    lw_login_key(&l, LW_KEY_ENTER, 0);
    type(&l, "secret");
    dl_draw(&s, &v, DL_ALL);
    save(dir, "desk-login");
    struct lw_login first;
    lw_login_first(&first);
    v.page = DL_SETUP;
    v.form = &first;
    type(&first, "olena");
    lw_login_key(&first, LW_KEY_ENTER, 0);
    type(&first, "secret");
    lw_login_ask_new(&first, "The password is too short.");
    dl_draw(&s, &v, DL_ALL);
    save(dir, "desk-setup");
    v.form = &l;
    v.page = DL_MENU;
    dl_draw(&s, &v, DL_ALL);
    save(dir, "desk-menu");
    v.page = DL_LOCKED;
    lw_login_for(&l, "sergey");
    lw_login_again(&l, "The password is wrong.");
    dl_draw(&s, &v, DL_ALL);
    save(dir, "desk-locked");
    v.page = DL_PASSWORD;
    lw_login_ask_new(&l, "The new password is too short.");
    dl_draw(&s, &v, DL_ALL);
    save(dir, "desk-password");

    /* What a utility's records look like on the console. */
    gfx_fill(&s, (struct gfx_rect){0, 0, W, H}, 0);
    const struct pad_palette *pal = &pad_palette_default;
    int y = 8;
    y += pad_draw_text(&s, 8, y, W - 16, PAD_DIM, "$ ld /boot", pal) + 6;
    char *cells[] = {"NAME", "SIZE", "TYPE", "boot.cfg", "512", "file", "kernel", "1835008", "file",
                     "drv", "-", "dir", "Документы", "4096", "dir"};
    struct pad_table t = {.cols = 3, .rows = 5, .cells = cells};
    t.align[1] = PAD_RIGHT;
    y += pad_draw_table(&s, 8, y, W - 16, &t, pal) + 6;
    y += pad_draw_text(&s, 8, y, W - 16, PAD_OK, "4 objects", pal) + 6;
    pad_draw_text(&s, 8, y, W - 16, PAD_ERROR, "ld: //node/x: not found", pal);
    save(dir, "pad-table");
    return 0;
}
