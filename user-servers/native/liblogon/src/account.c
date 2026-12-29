/* liblogon: see account.h. */
#include "account.h"

#include <nomad.h>
#include <nomad/proto/users.h>
#include <string.h>

int64_t lw_auth_call(struct nm_session *auth, uint64_t op, uint64_t a, uint64_t notify, uint64_t *word) {
    uint64_t data[4] = {op, 4, a, 0}, caps[4] = {notify, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP}, reply[4];
    if (nm_session_call(auth, data, caps, nullptr, reply, nullptr) != 0 || reply[0] != data[1])
        return -1;
    if (word)
        *word = reply[2];
    return (int64_t)reply[1];
}

void lw_account_watch(struct lw_account *a, struct nm_session *auth, struct nm_waiter *w, uint64_t bit) {
    *a = (struct lw_account){.auth = auth};
    uint64_t sender;
    int64_t lane = nm_wake_lane(w, bit, &sender);
    if (lane < 0 || lw_auth_call(auth, NM_USERS_OP_WATCH, 0, sender, nullptr) != NM_USERS_OK) {
        nm_log("login: no account events, the session is asked for");
        return;
    }
    a->events = (uint64_t)lane;
}

void lw_account_begin(struct lw_account *a, uint64_t session) {
    if (a->events)
        (void)nm_drain(a->events);
    a->session = session;
    a->next_check = 0;
}

bool lw_account_ended(struct lw_account *a) {
    uint64_t ticks = (uint64_t)nomad_time_now();
    if (!(a->events && nm_drain(a->events) > 0) && ticks < a->next_check)
        return false;
    a->next_check = ticks + (uint64_t)nomad_time_freq() * 5;
    return lw_auth_call(a->auth, NM_AUTH_OP_SESSION_LIVE, a->session, NM_VOID_CAP, nullptr) == NM_AUTH_E_NO_SESSION;
}

uint64_t lw_account_rights(struct lw_account *a) {
    uint64_t rights = 0;
    return lw_auth_call(a->auth, NM_AUTH_OP_SESSION_LIVE, a->session, NM_VOID_CAP, &rights) == 0 ? rights : 0;
}

/* One call with an edit in its frame; neither copy outlives it. */
static int64_t send_edit(struct nm_session *auth, uint64_t op, uint64_t a, struct nm_users_user_edit *edit,
                         uint64_t scratch_va) {
    uint8_t frame[NM_USERS_USER_EDIT_LEN];
    nm_users_user_edit_encode(edit, frame, sizeof frame);
    const int64_t status = nm_users_call(auth, op, a, 0, frame, sizeof frame, scratch_va, nullptr);
    memset_explicit(edit, 0, sizeof *edit);
    memset_explicit(frame, 0, sizeof frame);
    return status;
}

enum lw_accounts lw_accounts_look(struct nm_session *auth, uint64_t scratch_va, char name[LW_NAME_MAX + 1]) {
    uint64_t next[2] = {0};
    struct nm_users_user_info info;
    uint8_t frame[NM_USERS_USER_INFO_LEN] = {0};
    const int64_t status = nm_users_call(auth, NM_USERS_OP_USER_LIST, 0, 0, frame, sizeof frame, scratch_va, next);
    if (status == NM_USERS_E_NO_USER)
        return LW_ACCOUNTS_NONE;
    if (status != NM_USERS_OK || !nm_users_user_info_decode(&info, frame, sizeof frame))
        return LW_ACCOUNTS_UNKNOWN;
    const uint8_t *end = memchr(info.name, 0, LW_NAME_MAX + 1);
    if (next[0] != 0 || !(info.flags & NM_USERS_FLAG_NO_PASSWORD) || !end)
        return LW_ACCOUNTS_THERE;
    const size_t n = (size_t)(end - info.name);
    memcpy(name, info.name, n);
    name[n] = 0;
    /* The boot facts answer before there are any files. A proof needs the
     * store, and with the store the files are there. */
    struct nm_users_user_edit proof = {0};
    memcpy(proof.actor, name, n);
    return send_edit(auth, NM_USERS_OP_PROOF, 0, &proof, scratch_va) == NM_USERS_OK ? LW_ACCOUNTS_OPEN
                                                                                 : LW_ACCOUNTS_UNKNOWN;
}

int64_t lw_make_owner(struct nm_session *auth, const struct lw_login *l, uint64_t scratch_va) {
    struct nm_users_user_edit owner = {0};
    if (l->login_len >= sizeof owner.name || l->fresh_len >= sizeof owner.password)
        return NM_USERS_E_BAD_FIELD;
    memcpy(owner.name, l->login, l->login_len);
    memcpy(owner.password, l->fresh, l->fresh_len);
    return send_edit(auth, NM_USERS_OP_USER_ADD, 0, &owner, scratch_va);
}

int64_t lw_change_password(struct nm_session *auth, const struct lw_login *l, uint64_t scratch_va) {
    uint64_t cursor = 0, reply[2];
    struct nm_users_user_info info;
    for (unsigned guard = 0;; guard++) {
        uint8_t frame[NM_USERS_USER_INFO_LEN] = {0};
        int64_t st = nm_users_call(auth, NM_USERS_OP_USER_LIST, cursor, 0, frame, sizeof frame, scratch_va, reply);
        if (st != NM_USERS_OK)
            return st;
        if (!nm_users_user_info_decode(&info, frame, sizeof frame))
            return -1;
        if (strncmp((const char *)info.name, l->login, sizeof info.name) == 0)
            break;
        cursor = reply[0];
        if (cursor == 0 || guard == 4096)
            return NM_USERS_E_NO_USER;
    }
    struct nm_users_user_edit edit = {0};
    if (l->login_len >= sizeof edit.actor || l->pass_len >= sizeof edit.actor_password ||
        l->fresh_len >= sizeof edit.password)
        return NM_USERS_E_BAD_FIELD;
    memcpy(edit.actor, l->login, l->login_len);
    memcpy(edit.actor_password, l->pass, l->pass_len);
    memcpy(edit.password, l->fresh, l->fresh_len);
    return send_edit(auth, NM_USERS_OP_USER_PASSWORD, info.uid, &edit, scratch_va);
}

bool lw_prove(struct nm_session *auth, struct lw_login *l, uint64_t scratch_va) {
    struct nm_users_user_edit proof = {0};
    bool right = false;
    if (l->login_len < sizeof proof.actor && l->pass_len < sizeof proof.actor_password) {
        memcpy(proof.actor, l->login, l->login_len);
        memcpy(proof.actor_password, l->pass, l->pass_len);
        right = send_edit(auth, NM_USERS_OP_PROOF, 0, &proof, scratch_va) == NM_USERS_OK;
    }
    lw_login_wipe(l);
    return right;
}
