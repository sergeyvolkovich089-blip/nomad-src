/* nomad/console.h: a console for the shell and the programs it starts,
 * drawn into a surface the host owns: the low-level login's whole screen
 * or a window of the desktop.
 *
 * It serves both planes a console program speaks: pads (include/proto/pad.nidl:
 * lines, tables and questions, drawn as a transcript with an input line
 * under it) and terminals (include/proto/term.nidl: a grid on the whole area).
 * The shell is a program with a pad; each child it starts gets a session
 * of its own, on top of the shell's. The surface shows the top one.
 *
 * The host starts the shell (with con_shell_sender), feeds keys, calls
 * con_service after every wake and shows the rows it is told of. One
 * console per process: the shared rings sit at fixed addresses
 * (0x624000000000 to 0x626000000000). Not thread-safe. */
#ifndef NOMAD_CONSOLE_H
#define NOMAD_CONSOLE_H

#include <nomad/gfx.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct con;
struct nm_term_term_event;

struct con_host {
    void *ctx;
    /* Rows [lo, hi) changed: show them from surface->base (it changes
     * when a terminal comes to the front or leaves it). */
    void (*present)(void *ctx, int lo, int hi);
    /* Another session is in front: its program's name, and whether it is
     * a terminal. Keys typed for the one before are not for it. */
    void (*front)(void *ctx, const char *name, bool terminal);
};

struct con_config {
    struct gfx_surface *surface;
    int top;                  /* rows above belong to the host (a header) */
    const char *shell_name;
    struct nm_waiter *waiter; /* rung with `wake` when a session has words */
    uint64_t wake;
    struct nm_pm *pm;         /* the terminal's signals go through it */
    struct con_host host;
};

/* The surface below `top` is cleared. NULL: no memory. */
struct con *con_open(const struct con_config *config);
/* The transferable reference for the shell's LAUNCH_PAD; < 0: none. */
int64_t con_shell_sender(struct con *c);
/* Ends every session: their programs see a hangup. */
void con_close(struct con *c);

/* The sessions' words, records and questions; draws what changed. */
void con_service(struct con *c);
/* Milliseconds until the drawing changes by itself (a blink), or
 * UINT32_MAX. */
uint32_t con_next_ms(const struct con *c);

/* A line of the host's own in the transcript, and all of it again. */
void con_print(struct con *c, enum pad_style style, const char *line);
void con_redraw(struct con *c);

/* A terminal is in front: it takes events (con_terminal_key), a pad
 * takes con_key. */
bool con_in_terminal(const struct con *c);

enum con_key {
    CON_K_CHAR, /* cp holds the character */
    CON_K_ENTER,
    CON_K_BACKSPACE,
    CON_K_ESCAPE,
    CON_K_CANCEL,    /* Ctrl+C: stops the program, or clears the line */
    CON_K_SUSPEND,   /* Ctrl+Z */
    CON_K_KILL_LINE, /* Ctrl+U */
    CON_K_CLEAR,     /* Ctrl+L */
};

void con_key(struct con *c, enum con_key key, uint32_t cp);
void con_terminal_key(struct con *c, const struct nm_term_term_event *event);

/* The character of a HID key (usage page 7) in the US layout, or 0: for
 * a host whose text comes apart from its keys, and Ctrl with a letter. */
uint32_t con_us_character(uint32_t key, bool shift);

/* Whether the shell itself is asking and `word` is all that is typed: a
 * word of the host's own (as "lock"). con_take_word then moves it into
 * the transcript; the shell never sees it. */
bool con_word_is(const struct con *c, const char *word);
void con_take_word(struct con *c);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_CONSOLE_H */
