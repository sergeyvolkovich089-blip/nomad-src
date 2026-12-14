/* The console's side of proto/pad.nidl: one pad session per program
 * the shell runs. The program's records land in the shell's own pad
 * (the transcript), drawn exactly like the shell's output. */
#ifndef LWSYSLOGIN_PADHOST_H
#define LWSYSLOGIN_PADHOST_H

#include <nomad/nm.h>
#include <nomad/pad.h>
#include <stdint.h>

struct lw_padhost;

/* A session whose sender carries `badge`; NULL when out of resources. */
struct lw_padhost *lw_padhost_create(uint64_t badge);

/* A transferable send-only reference for the child's ROLE_PAD. */
int64_t lw_padhost_sender(const struct lw_padhost *h);

/* Serves OPEN, KICK and CLOSE, then replays what the program published
 * into `out` (a bounded batch, so the keyboard stays responsive). */
void lw_padhost_service(struct lw_padhost *h, struct pad *out);

/* Wakes `w` with `bit` whenever the session's door gets a word (OPEN,
 * EVENT_KICK, CLOSE): the shell sleeps instead of polling. */
int64_t lw_padhost_watch(struct lw_padhost *h, struct nm_waiter *w, uint64_t bit);

/* The program is gone: replays the rest, closes a half-sent table,
 * frees everything. */
void lw_padhost_destroy(struct lw_padhost *h, struct pad *out);

/* The prompt of the program's open question (pad_console_ask), or null;
 * `secret`: do not show the typed line. */
const char *lw_padhost_asking(const struct lw_padhost *h, bool *secret);
/* Answers it; `text` null: the user gave no answer. */
void lw_padhost_answer(struct lw_padhost *h, struct pad *out, const char *text, size_t len);

#endif /* LWSYSLOGIN_PADHOST_H */
