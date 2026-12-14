/* lwsyslogin: the low-level console login (NOMAD Low Level user IO).
 *
 * The recovery-mode console: it holds the framebuffer and seat0 (with
 * SAS), shows the login screen, hands the credentials to srv-auth's
 * LOGON and then starts nsh, serving its pad. For now it is also the
 * default login; later it runs only when the bootloader's command line
 * asks for recovery mode, and srv-dm is the normal one.
 *
 * This header is the host-tested core: the login state machine, the
 * screen drawn on a gfx surface, and the plain-text form for a machine
 * without a framebuffer (serial). The composition (srv-input keys,
 * the auth session, spawning nsh) lives in main.c on the target.
 *
 * The password is never shown, not even as stars, and is wiped
 * (memset_explicit) as soon as it has been handed over or abandoned. */
#ifndef LWSYSLOGIN_LOGIN_H
#define LWSYSLOGIN_LOGIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct gfx_surface;
struct pad_sink;

#define LW_LOGIN_MAX 64
#define LW_PASS_MAX 64 /* srv-auth CRED_MAX */
#define LW_NEW_PASS_MAX 63 /* the user plane's field less its NUL */
#define LW_MSG_MAX 80

/* Wall-clock time for the header line, local time. */
struct lw_clock {
    int year, mon, day; /* mon 1..12 */
    int hour, min;
};

/* "12.8.2026 5.27": day.month.year hour.minute, minutes two digits. */
void lw_format_stamp(char *buf, size_t n, const struct lw_clock *c);

enum lw_field {
    LW_FIELD_LOGIN,
    LW_FIELD_PASSWORD,
    LW_FIELD_NEW,    /* the account must choose a new password */
    LW_FIELD_REPEAT, /* the same, typed again */
    LW_FIELD_BUSY,   /* credentials submitted; keys are ignored */
};

/* What the last key did; the plain renderer prints from it. */
enum lw_event {
    LW_EV_NONE,
    LW_EV_ECHO,         /* a visible character joined the login */
    LW_EV_ERASE,        /* the login's last character went */
    LW_EV_TO_PASSWORD,  /* Enter on the login */
    LW_EV_TO_LOGIN,     /* Backspace on an empty password */
    LW_EV_RESET,        /* Escape: both fields cleared */
    LW_EV_SUBMIT,       /* Enter on the password (or on the repeat) */
    LW_EV_TO_NEW,       /* the new password (again): l->msg says why */
    LW_EV_TO_REPEAT,    /* Enter on the new password */
};

struct lw_login {
    enum lw_field field;
    enum lw_event last;
    size_t login_len, pass_len;
    char login[LW_LOGIN_MAX + 1];
    char pass[LW_PASS_MAX + 1];
    /* The password change the server asked for: `pass` stays the old. */
    bool change;
    size_t fresh_len, again_len;
    char fresh[LW_NEW_PASS_MAX + 1], again[LW_NEW_PASS_MAX + 1];
    char msg[LW_MSG_MAX]; /* shown above the frame; empty for none */
    unsigned failures;
};

enum lw_key {
    LW_KEY_CHAR, /* cp holds the code point */
    LW_KEY_ENTER,
    LW_KEY_BACKSPACE,
    LW_KEY_ESCAPE,
};

enum lw_action {
    LW_NONE,   /* nothing changed */
    LW_REDRAW, /* the screen changed */
    LW_ECHO,   /* plain mode: one visible character was added */
    LW_SUBMIT, /* login and pass are complete: call LOGON */
    LW_CHANGE, /* fresh is complete: USER_PASSWORD, then LOGON with it */
};

void lw_login_init(struct lw_login *l);

/* Feeds one key. Control code points are ignored; the login takes only
 * printable characters and no spaces. */
enum lw_action lw_login_key(struct lw_login *l, enum lw_key key, uint32_t cp);

/* LOGON said the account must change its password (or the new one was
 * refused): asks for it under `why`. The login and the old password
 * stay for USER_PASSWORD. */
void lw_login_ask_new(struct lw_login *l, const char *why);

/* Adds a code point to a NUL-terminated line of `*len` bytes (at most
 * `cap` without the NUL), or drops the last one. */
bool lw_text_append(char *buf, size_t *len, size_t cap, uint32_t cp);
void lw_text_erase(char *buf, size_t *len);

/* After LW_SUBMIT the caller has copied the credentials out; this wipes
 * the passwords. Then call lw_login_result with LOGON's answer. */
void lw_login_wipe(struct lw_login *l);

/* ok: the session starts (the state resets for the next login).
 * !ok: "login incorrect", back to an empty login field. */
void lw_login_result(struct lw_login *l, bool ok);

/* The whole screen: header with the stamp between two rules, black
 * field, the message line, the white frame with the prompts. */
void lw_draw_screen(struct gfx_surface *s, const struct lw_login *l, const struct lw_clock *c);

/* The header panel alone (the shell screen keeps it); returns the first
 * row below it, shadow included. Draws over what is there. */
int lw_draw_header(struct gfx_surface *s, const struct lw_clock *c);
/* The heartbeat: a row of dots in the header's right end, one of them
 * lit, `phase` picking which. The screen's owner moves it on a timer, so
 * a frozen row means a frozen system (or a frozen lwsyslogin). Draws
 * over the header only; returns the rows it touched in *lo..*hi. */
void lw_draw_heartbeat(struct gfx_surface *s, unsigned phase, int *lo, int *hi);
#define LW_HEARTBEAT_MS 250u

/* The shell's input line, in the login panel's style at the bottom: the
 * prompt, the gray-underlined field with the text's tail, the cursor. */
void lw_draw_prompt_panel(struct gfx_surface *s, const char *prompt, const char *text, size_t n);
/* The first row of that panel (the transcript ends above it). */
int lw_prompt_panel_top(const struct gfx_surface *s);

/* The console's pad palette: tables as white panels with the green
 * shadow and gray rules, text in the screen's colors. */
extern const struct pad_palette lw_console_palette;

/* Plain mode (serial). The banner: rule, stamp line, rule. */
void lw_plain_banner(struct pad_sink *out, const struct lw_clock *c);
/* The message (if any) and a fresh "login: " prompt: at start and after
 * lw_login_result. */
void lw_plain_prompt(struct pad_sink *out, const struct lw_login *l);
/* Prints what the last key did (l->last): the echoed character, an
 * erase, the next prompt. The password is never echoed. */
void lw_plain_react(struct pad_sink *out, const struct lw_login *l);

#endif /* LWSYSLOGIN_LOGIN_H */
