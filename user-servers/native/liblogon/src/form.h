/* liblogon: the login form as a state machine, without a screen.
 *
 * Both login programs feed it keys and draw it their own way: lwsyslogin
 * (the recovery console) and desklogin (the desktop's login).
 *
 * The password is never shown and is wiped as soon as it has been handed
 * over or abandoned. */
#ifndef LIBLOGON_FORM_H
#define LIBLOGON_FORM_H

#include "keymap.h" /* libconsole */

#include <stddef.h>
#include <stdint.h>

#define LW_LOGIN_MAX 64
#define LW_PASS_MAX 64 /* srv-auth CRED_MAX */
#define LW_NEW_PASS_MAX 63 /* the user plane's field less its NUL */
#define LW_NAME_MAX 15 /* the user plane's NAME_MAX: a new account's name */
#define LW_MSG_MAX 80

enum lw_field {
    LW_FIELD_LOGIN,
    LW_FIELD_PASSWORD,
    LW_FIELD_NEW,    /* the account must choose a new password */
    LW_FIELD_REPEAT, /* the same, typed again */
    LW_FIELD_BUSY,   /* credentials submitted; keys are ignored */
};

/* What the last key did; the plain renderer prints from it. */
enum lw_event {
    LW_EV_NONE,
    LW_EV_ECHO,         /* a visible character joined the login */
    LW_EV_ERASE,        /* the login's last character went */
    LW_EV_TO_PASSWORD,  /* Enter on the login */
    LW_EV_TO_LOGIN,     /* Backspace on an empty password */
    LW_EV_RESET,        /* Escape: both fields cleared */
    LW_EV_SUBMIT,       /* Enter on the password (or on the repeat) */
    LW_EV_TO_NEW,       /* the new password (again): l->msg says why */
    LW_EV_TO_REPEAT,    /* Enter on the new password */
};

struct lw_login {
    enum lw_field field;
    enum lw_event last;
    size_t login_len, pass_len;
    char login[LW_LOGIN_MAX + 1];
    char pass[LW_PASS_MAX + 1];
    /* The password change the server asked for: `pass` stays the old. */
    bool change;
    size_t fresh_len, again_len;
    char fresh[LW_NEW_PASS_MAX + 1], again[LW_NEW_PASS_MAX + 1];
    char msg[LW_MSG_MAX]; /* shown beside the form; empty for none */
    unsigned failures;
    /* The account is given (a locked screen, a password change): the login
     * is not asked for and cannot be left. */
    bool fixed;
    /* The first account of a system: a name and a new password, typed
     * twice. `pass` stays empty. */
    bool first;
};

enum lw_key {
    LW_KEY_CHAR, /* cp holds the code point */
    LW_KEY_ENTER,
    LW_KEY_BACKSPACE,
    LW_KEY_ESCAPE,
};

/* A key of the keyboard as the form knows it; false: it has no use for it. */
bool lw_form_key(enum lw_keycode code, enum lw_key *key);

enum lw_action {
    LW_NONE,   /* nothing changed */
    LW_REDRAW, /* the screen changed */
    LW_ECHO,   /* plain mode: one visible character was added */
    LW_SUBMIT, /* login and pass are complete: call LOGON */
    LW_CHANGE, /* fresh is complete: USER_PASSWORD (`first`: lw_make_owner), then LOGON with it */
    LW_CANCEL, /* Escape where the account is given: all fields are empty */
};

void lw_login_init(struct lw_login *l);

/* The form for one given account: it asks for the password alone. */
void lw_login_for(struct lw_login *l, const char *login);

/* The form for the first account of a system. The name takes only what a
 * name may have; capitals become small letters. */
void lw_login_first(struct lw_login *l);

/* The password was refused: asks for it again under `why`, the login
 * stays. */
void lw_login_again(struct lw_login *l, const char *why);

/* Feeds one key. Control code points are ignored; the login takes only
 * printable characters and no spaces. */
enum lw_action lw_login_key(struct lw_login *l, enum lw_key key, uint32_t cp);

/* LOGON said the account must change its password (or the new one was
 * refused): asks for it under `why`. The login and the old password
 * stay for USER_PASSWORD. */
void lw_login_ask_new(struct lw_login *l, const char *why);

/* After LW_SUBMIT the caller has copied the credentials out; this wipes
 * the passwords. Then call lw_login_result with LOGON's answer. */
void lw_login_wipe(struct lw_login *l);

/* ok: the session starts (the state resets for the next login).
 * !ok: "login incorrect", back to an empty login field. */
void lw_login_result(struct lw_login *l, bool ok);

#endif /* LIBLOGON_FORM_H */
