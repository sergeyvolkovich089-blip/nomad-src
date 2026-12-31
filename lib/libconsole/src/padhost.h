/* The console's side of include/proto/pad.nidl: one pad session per program
 * the shell runs. The program's records land in the shell's own pad
 * (the transcript), drawn exactly like the shell's output. */
#ifndef LIBCONSOLE_PADHOST_H
#define LIBCONSOLE_PADHOST_H

#include <nomad/nm.h>
#include <nomad/pad.h>
#include <stdint.h>

struct lw_padhost;

/* A session whose sender carries `badge`, its ring mapped at `ring_va`
 * (64 KiB); NULL when out of resources. */
struct lw_padhost *lw_padhost_create(uint64_t badge, uint64_t ring_va);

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

/* pad v2. A CHILD the client asked for since the last call: its kind
 * (NM_PAD_CHILD_*), the reply channel (the caller answers it with
 * lw_padhost_child_reply) and the name the client wrote. */
bool lw_padhost_child_request(struct lw_padhost *h, uint64_t *kind, uint64_t *reply, char name[64]);
/* Answers a CHILD: `sender` < 0 refuses; otherwise the reference (moved)
 * and the session's badge. Releases `reply`. */
void lw_padhost_child_reply(uint64_t reply, int64_t sender, uint64_t badge);
/* A CHILD_END the client sent: the child session's badge and the
 * child's status (0..255). */
bool lw_padhost_child_ended(struct lw_padhost *h, uint64_t *badge, int *status);
/* Ctrl+C for the client's child: bumps `cancel` and wakes the client. */
void lw_padhost_cancel(struct lw_padhost *h);

/* v3: Ctrl+Z in front of this session's child (the `suspend` count). */
void lw_padhost_suspend(struct lw_padhost *h);

/* v3: the next CHILD_SHOW the client sent: its child's session badge and
 * whether it goes to the front (else the background). */
bool lw_padhost_child_show(struct lw_padhost *h, uint64_t *badge, bool *front);

#endif /* LIBCONSOLE_PADHOST_H */
