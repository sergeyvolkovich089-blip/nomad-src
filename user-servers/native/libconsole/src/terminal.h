#ifndef LIBCONSOLE_TERMINAL_H
#define LIBCONSOLE_TERMINAL_H

#include <stdint.h>

struct gfx_surface;
struct nm_term_term_event;
struct lw_terminal;

/* One foreground child owns the terminal until it exits. */
struct lw_terminal *lw_terminal_create(const struct gfx_surface *surface, uint64_t badge);
int64_t lw_terminal_sender(const struct lw_terminal *term);
void lw_terminal_service(struct lw_terminal *term);
/* Pushes a key, or answers the signal (SIGINT, SIGQUIT, SIGTSTP) it is
 * under the session's termios, for the foreground group in `group`. */
int lw_terminal_key(struct lw_terminal *term, const struct nm_term_term_event *event, uint64_t *group);
bool lw_terminal_draw(struct lw_terminal *term, struct gfx_surface *surface);
void lw_terminal_destroy(struct lw_terminal *term);

struct nm_waiter;
/* Wakes `w` with `bit` on every word at the session's door. */
int64_t lw_terminal_watch(struct lw_terminal *term, struct nm_waiter *w, uint64_t bit);
/* Milliseconds until the drawing changes by itself (blink, bell). */
unsigned lw_terminal_next_ms(const struct lw_terminal *term);

#endif
