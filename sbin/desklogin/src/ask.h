/* desklogin: what the user reads before a password confirms a change of the
 * accounts that a program asked for (PROPOSE, include/proto/users.nidl). */
#ifndef DESKLOGIN_ASK_H
#define DESKLOGIN_ASK_H

#include <nomad/proto/users.h>
#include <stdint.h>

enum { DL_ASK_LINES = 8, DL_ASK_LINE = 80 };

struct dl_ask {
    char title[48];
    char lines[DL_ASK_LINES][DL_ASK_LINE];
    unsigned count;
};

/* Fills `ask` with all that the proposal `what` (PROPOSAL_NEXT's word) would
 * change; `now` is the account as it is, null for a new one. False: it cannot
 * be told in full, so it must not be confirmed. */
bool dl_ask_tell(struct dl_ask *ask, uint64_t what, const struct nm_users_user_edit *edit,
                 const struct nm_users_user_info *now);

#endif /* DESKLOGIN_ASK_H */
