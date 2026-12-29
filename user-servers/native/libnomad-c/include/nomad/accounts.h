/* nomad/accounts.h: the accounts of this system, for programs with windows
 * (the service "accounts"). A program reads who there is and asks for changes;
 * the user confirms them after Ctrl+Alt+Delete, on a screen no program can
 * draw, and only there are passwords typed. */
#ifndef NOMAD_ACCOUNTS_H
#define NOMAD_ACCOUNTS_H

#include <nomad/nm.h>
#include <nomad/proto/users.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The address space it takes, page-aligned. */
#define NM_ACCOUNTS_SPAN (4 * UINT64_C(4096))

struct nm_accounts {
    struct nm_session session;
    uint64_t va;
};

/* Whether the program has the service: not in every system, and not for
 * everybody. */
int nm_accounts_granted(void);

int nm_accounts_open(struct nm_accounts *a, uint64_t va);
void nm_accounts_close(struct nm_accounts *a);

/* The account at `cursor` (0: the first); `next` is 0 after the last.
 * NM_USERS_OK, a refusal of the server, or -1 when it does not answer (the
 * same below). */
int64_t nm_accounts_list(struct nm_accounts *a, uint64_t cursor, struct nm_users_user_info *info, uint64_t *next);

/* Asks for the change `kind` (NM_USERS_PROPOSE_*) of the account `edit->uid`:
 * `fields` (NM_USERS_FIELD_*) of it for PROPOSE_UPDATE. `id` is for the calls
 * below. One change waits at a time; a later one takes its place. */
int64_t nm_accounts_propose(struct nm_accounts *a, uint64_t kind, uint64_t fields,
                            const struct nm_users_user_edit *edit, uint64_t *id);

/* What became of it: `done` is 0 while it waits for the user, then `outcome`
 * is the status it ended with (asked once: the server forgets it then). */
int64_t nm_accounts_outcome(struct nm_accounts *a, uint64_t id, int *done, uint64_t *outcome);

/* Takes the change back, unless the user is confirming it just now. */
int64_t nm_accounts_withdraw(struct nm_accounts *a, uint64_t id);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_ACCOUNTS_H */
