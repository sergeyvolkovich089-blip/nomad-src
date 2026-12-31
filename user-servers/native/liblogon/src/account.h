/* liblogon: what a login screen asks srv-auth beside LOGON. */
#ifndef LIBLOGON_ACCOUNT_H
#define LIBLOGON_ACCOUNT_H

#include "form.h"

#include <nomad/nm.h>
#include <stdint.h>

/* One call on the auth door without a frame: the status word, or -1.
 * `notify` is a capability to move (NM_VOID_CAP: none). */
int64_t lw_auth_call(struct nm_session *auth, uint64_t op, uint64_t a, uint64_t notify, uint64_t *word);

/* The open session and the server's word about it. */
struct lw_account {
    struct nm_session *auth;
    uint64_t events; /* the account events' channel (USERS WATCH), 0 when refused */
    uint64_t session, next_check;
};

/* Asks for the account events under `bit` of `w`. Without them
 * lw_account_ended still finds out, a few seconds later. */
void lw_account_watch(struct lw_account *a, struct nm_session *auth, struct nm_waiter *w, uint64_t bit);

/* The session that LOGON has just opened. */
void lw_account_begin(struct lw_account *a, uint64_t session);

/* Whether the session was ended from outside (the account was locked,
 * removed or given a new password). Asks after an event and every few
 * seconds. */
bool lw_account_ended(struct lw_account *a);

/* The rights of the open session's account; 0 when it is gone. */
uint64_t lw_account_rights(struct lw_account *a);

/* Who may log in here. */
enum lw_accounts {
    LW_ACCOUNTS_UNKNOWN, /* the server does not know yet: ask again */
    LW_ACCOUNTS_NONE,    /* nobody: the owner's account comes first (lw_make_owner) */
    LW_ACCOUNTS_OPEN,    /* one account, and it has no password: nothing to ask for */
    LW_ACCOUNTS_THERE,
};

/* `name`: LW_ACCOUNTS_OPEN's account. */
enum lw_accounts lw_accounts_look(struct nm_session *auth, uint64_t scratch_va, char name[LW_NAME_MAX + 1]);

/* The first account of the system, from a filled `first` form (LW_CHANGE).
 * NM_USERS_OK, the server's refusal, or -1. */
int64_t lw_make_owner(struct nm_session *auth, const struct lw_login *l, uint64_t scratch_va);

/* The new password of a filled form (LW_CHANGE), with the old one as the
 * proof. NM_USERS_OK, the server's refusal, or -1. */
int64_t lw_change_password(struct nm_session *auth, const struct lw_login *l, uint64_t scratch_va);

/* Whether the form's password is the account's; it is wiped. An account
 * without one has the empty password. */
bool lw_prove(struct nm_session *auth, struct lw_login *l, uint64_t scratch_va);

#endif /* LIBLOGON_ACCOUNT_H */
