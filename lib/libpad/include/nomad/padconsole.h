/* nomad/padconsole.h: a program's pad session with its console.
 *
 * A launcher that shows records (the console's nsh) grants the program
 * a pad session (ROLE_PAD, include/proto/pad.nidl). pad_console_open finds it,
 * opens it and puts the pad on the shared ring; what the program prints
 * with stdio goes there too. Without a session, or when the program has
 * printed before, it returns -1 and the program prints plain text
 * (pad_open_text), which has its place in the window by itself.
 *
 *     struct pad out;
 *     if (pad_console_open(&out, RING_VA) != 0)
 *         pad_open_text(&out, sink);
 *     ...
 *     pad_close(&out);
 *     pad_console_close(&out);
 *
 * Target only (nomad syscalls, libnomad-c). */
#ifndef NOMAD_PADCONSOLE_H
#define NOMAD_PADCONSOLE_H

#include <nomad/pad.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maps the ring (64 KiB) at ring_va. 0, or -1: no session, or OPEN
 * refused. */
int pad_console_open(struct pad *p, uint64_t ring_va);

/* Asks the user for a line on the console's input panel; `secret`: the
 * typed text is not shown. Returns its length (`buf` NUL-terminated;
 * wipe a secret after use), -1 without a console, -2 when the user gave
 * none (Escape). Output written before is shown first. */
int pad_console_ask(struct pad *p, const char *prompt, bool secret, char *buf, size_t cap);

/* v2, for a shell: a console session for a child named `name` (its
 * panel shows the name), a pad or a terminal (NM_PAD_CHILD_*). Returns
 * a send-only reference to give the child at launch (the caller's to
 * destroy) and the session's badge in *session; -1 when refused. */
int64_t pad_console_child(struct pad *p, uint64_t kind, const char *name, uint64_t *session);

/* v2: the child of `session` is gone with `status` (0..255; the
 * console holds a failed terminal child's last screen); the console
 * drops its session. */
void pad_console_child_end(struct pad *p, uint64_t session, int status);

/* The console is gone, or there was none: nobody reads the output or
 * answers. A shell looks while it waits for a child (the sleep handle
 * below rings), and hangs its jobs up. */
bool pad_console_gone(const struct pad *p);

/* v2: the console's Ctrl+C count (pad children in front). A shell
 * compares it with the count it saw last. */
uint32_t pad_console_cancels(const struct pad *p);

/* v3: the console's Ctrl+Z count (pad children in front), like
 * pad_console_cancels. */
uint32_t pad_console_suspends(const struct pad *p);

/* v3: the child of `session` leaves the front (a background job: it
 * lives on, unseen) or comes back to it. */
void pad_console_child_show(struct pad *p, uint64_t session, bool front);

/* The sleep handle the console's words ring (a shell parks its other
 * waits on it too); 0 without a console. */
uint64_t pad_console_wake(const struct pad *p);

/* After pad_close: tells the console the output is complete. What the
 * program prints later goes to the log. */
void pad_console_close(struct pad *p);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_PADCONSOLE_H */
