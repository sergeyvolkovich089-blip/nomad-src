/* The accounts at srv-auth, read and proposed to: see nomad/accounts.h. */
#include <nomad/accounts.h>

#include <string.h>

enum { TAG = 'a' | 'c' << 8 }; /* permabi's accounts_app_brand */

static uint64_t door(void) {
    const struct nm_entry *e;
    for (unsigned i = 0; (e = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++)
        if (e->badge >> 48 == TAG)
            return e->handle;
    return NM_VOID_CAP;
}

int nm_accounts_granted(void) { return door() != NM_VOID_CAP; }

int nm_accounts_open(struct nm_accounts *a, uint64_t va) {
    const uint64_t to = door();
    memset(a, 0, sizeof *a);
    a->va = va;
    return to == NM_VOID_CAP ? -1 : nm_session_open(&a->session, to, va);
}

void nm_accounts_close(struct nm_accounts *a) {
    nm_session_close(&a->session);
    memset(a, 0, sizeof *a);
}

static int64_t call(struct nm_accounts *a, uint64_t op, uint64_t x, uint64_t y, void *frame, size_t len,
                    uint64_t out[2]) {
    /* The session's ring is before it. */
    return nm_users_call(&a->session, op, x, y, frame, len, a->va + NM_ACCOUNTS_SPAN - 4096, out);
}

int64_t nm_accounts_list(struct nm_accounts *a, uint64_t cursor, struct nm_users_user_info *info, uint64_t *next) {
    uint8_t frame[NM_USERS_USER_INFO_LEN] = {0};
    uint64_t out[2] = {0};
    const int64_t status = call(a, NM_USERS_OP_USER_LIST, cursor, 0, frame, sizeof frame, out);
    *next = out[0];
    return status != NM_USERS_OK || nm_users_user_info_decode(info, frame, sizeof frame) ? status : -1;
}

int64_t nm_accounts_propose(struct nm_accounts *a, uint64_t kind, uint64_t fields,
                            const struct nm_users_user_edit *edit, uint64_t *id) {
    uint8_t frame[NM_USERS_USER_EDIT_LEN];
    uint64_t out[2] = {0};
    nm_users_user_edit_encode(edit, frame, sizeof frame);
    const int64_t status = call(a, NM_USERS_OP_PROPOSE, kind, fields, frame, sizeof frame, out);
    *id = out[0];
    return status;
}

int64_t nm_accounts_outcome(struct nm_accounts *a, uint64_t id, int *done, uint64_t *outcome) {
    uint64_t out[2] = {0};
    const int64_t status = call(a, NM_USERS_OP_PROPOSAL_STATE, id, 0, nullptr, 0, out);
    *done = out[0] != 0;
    *outcome = out[1];
    return status;
}

int64_t nm_accounts_withdraw(struct nm_accounts *a, uint64_t id) {
    return call(a, NM_USERS_OP_PROPOSAL_STATE, id, 1, nullptr, 0, nullptr);
}
