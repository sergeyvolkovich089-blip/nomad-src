/* desklogin: what the login screen shows, drawn on a gfx surface (tested
 * on the host). */
#ifndef DESKLOGIN_VIEW_H
#define DESKLOGIN_VIEW_H

#include "ask.h"
#include "clock.h" /* liblogon */
#include "form.h"

#include <nomad/gfx.h>

enum dl_page {
    DL_LOGIN,    /* the form: name and password, or a new password */
    DL_SETUP,    /* a system without accounts: its owner's name and password */
    DL_MENU,     /* Ctrl+Alt+Delete over a running session */
    DL_LOCKED,   /* the password of the session's user */
    DL_PASSWORD, /* the user changes the password */
    DL_CONFIRM,  /* a program's change of the accounts, and the password for it */
    DL_WAIT,     /* one line: something is going on */
};

enum dl_choice { DL_RETURN, DL_LOCK, DL_CHANGE, DL_LOGOFF, DL_RESTART, DL_OFF, DL_CHOICES };

struct dl_view {
    enum dl_page page;
    const struct lw_login *form;
    const char *user; /* the session's; the pages after DL_LOGIN */
    const char *line; /* DL_WAIT's, and a word above DL_MENU's choices */
    enum dl_choice chosen;
    const struct dl_ask *ask; /* DL_CONFIRM's */
    struct lw_clock clock;
};

enum dl_part {
    DL_ALL,
    DL_CARD,  /* the panel in the middle: a key was pressed */
    DL_TIME,  /* the clock above it */
};

/* Where the panel is on this page. One of another size leaves its edges
 * behind: then all is drawn. */
struct gfx_rect dl_card(const struct gfx_surface *s, const struct dl_view *v);

/* Draws a part and returns the rectangle to show. */
struct gfx_rect dl_draw(struct gfx_surface *s, const struct dl_view *v, enum dl_part part);

#endif /* DESKLOGIN_VIEW_H */
