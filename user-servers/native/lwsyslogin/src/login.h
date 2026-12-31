/* lwsyslogin: the low-level console login (NOMAD Low Level user IO).
 *
 * The recovery-mode console: it holds the framebuffer and seat0 (with
 * SAS), shows the login screen, hands the credentials to srv-auth's
 * LOGON and then starts nsh, serving its pad. For now it is also the
 * default login; later it runs only when the bootloader's command line
 * asks for recovery mode, and srv-dm is the normal one.
 *
 * This header is the host-tested core: the screen drawn on a gfx
 * surface, and the plain-text form for a machine without a framebuffer
 * (serial). The form behind both is liblogon's (form.h). The composition
 * (the session, spawning nsh) lives in main.c on the target.
 *
 * The password is never shown, not even as stars, and is wiped
 * (memset_explicit) as soon as it has been handed over or abandoned. */
#ifndef LWSYSLOGIN_LOGIN_H
#define LWSYSLOGIN_LOGIN_H

#include "clock.h" /* liblogon */
#include "form.h"

#include <stddef.h>
#include <stdint.h>

struct gfx_surface;
struct pad_sink;

/* "12.8.2026 5.27": day.month.year hour.minute, minutes two digits. */
void lw_format_stamp(char *buf, size_t n, const struct lw_clock *c);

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

/* Plain mode (serial). The banner: rule, stamp line, rule. */
void lw_plain_banner(struct pad_sink *out, const struct lw_clock *c);
/* The message (if any) and a fresh "login: " prompt: at start and after
 * lw_login_result. */
void lw_plain_prompt(struct pad_sink *out, const struct lw_login *l);
/* Prints what the last key did (l->last): the echoed character, an
 * erase, the next prompt. The password is never echoed. */
void lw_plain_react(struct pad_sink *out, const struct lw_login *l);

#endif /* LWSYSLOGIN_LOGIN_H */
