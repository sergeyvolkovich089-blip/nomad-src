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
    uint8_t frame[NM_USERS_USER_EDIT_LEN];
    int64_t st = NM_USERS_E_BAD_FIELD;
    if (l->login_len < sizeof edit.actor && l->pass_len < sizeof edit.actor_password &&
        l->fresh_len < sizeof edit.password) {
        memcpy(edit.actor, l->login, l->login_len);
        memcpy(edit.actor_password, l->pass, l->pass_len);
        memcpy(edit.password, l->fresh, l->fresh_len);
        nm_users_user_edit_encode(&edit, frame, sizeof frame);
        st = nm_users_call(auth, NM_USERS_OP_USER_PASSWORD, info.uid, 0, frame, sizeof frame, scratch_va, reply);
    }
    memset_explicit(&edit, 0, sizeof edit);
    memset_explicit(frame, 0, sizeof frame);
    return st;
}

bool lw_prove(struct nm_session *auth, struct lw_login *l, uint64_t scratch_va) {
    struct nm_users_user_edit proof = {0};
    uint8_t frame[NM_USERS_USER_EDIT_LEN];
    bool right = false;
    if (l->login_len < sizeof proof.actor && l->pass_len < sizeof proof.actor_password) {
        memcpy(proof.actor, l->login, l->login_len);
        memcpy(proof.actor_password, l->pass, l->pass_len);
        nm_users_user_edit_encode(&proof, frame, sizeof frame);
        right = nm_users_call(auth, NM_USERS_OP_PROOF, 0, 0, frame, sizeof frame, scratch_va, nullptr) == NM_USERS_OK;
    }
    memset_explicit(&proof, 0, sizeof proof);
    memset_explicit(frame, 0, sizeof frame);
    lw_login_wipe(l);
    return right;
}
