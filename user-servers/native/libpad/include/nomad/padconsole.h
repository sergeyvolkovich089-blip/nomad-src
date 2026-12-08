/* nomad/padconsole.h: a program's pad session with its console.
 *
 * A launcher that shows records (the console's nsh) grants the program
 * a pad session (ROLE_PAD, proto/pad.nidl). pad_console_open finds it,
 * opens it and puts the pad on the shared ring; without one it returns
 * -1 and the program prints plain text (pad_open_text) as before.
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
#include <stdint.h>

/* Maps the ring (64 KiB) at ring_va. 0, or -1: no session, or OPEN
 * refused. */
int pad_console_open(struct pad *p, uint64_t ring_va);

/* After pad_close: tells the console the output is complete. */
void pad_console_close(struct pad *p);

#endif /* NOMAD_PADCONSOLE_H */
