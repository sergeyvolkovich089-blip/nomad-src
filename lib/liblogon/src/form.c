/* liblogon: see form.h. */
#include "form.h"
#include "panel.h"

#include <stdio.h>
#include <string.h>

/* A wipe the compiler may not elide. C23's memset_explicit is the
 * right word, but not every host libc declares it yet (the target SDK
 * does); where it is missing a volatile byte loop is the honest stand-in. */
static void wipe_bytes(void *p, size_t n) {
    volatile unsigned char *q = p;
    while (n--)
        *q++ = 0;
}

void lw_login_init(struct lw_login *l) {
    memset(l, 0, sizeof *l);
}

static void wipe_fresh(struct lw_login *l) {
    wipe_bytes(l->fresh, sizeof l->fresh);
    wipe_bytes(l->again, sizeof l->again);
    l->fresh_len = l->again_len = 0;
    l->change = false;
}

static void wipe_pass(struct lw_login *l) {
    wipe_fresh(l);
    wipe_bytes(l->pass, sizeof l->pass);
    l->pass_len = 0;
}

void lw_login_for(struct lw_login *l, const char *login) {
    lw_login_init(l);
    size_t n = strlen(login);
    l->login_len = n < LW_LOGIN_MAX ? n : LW_LOGIN_MAX;
    memcpy(l->login, login, l->login_len);
    l->fixed = true;
    l->field = LW_FIELD_PASSWORD;
}

void lw_login_first(struct lw_login *l) {
    lw_login_init(l);
    l->first = true;
}

/* A character of a new account's name: a letter first, then digits, - and
 * _ too. 0: it has no place there. */
static uint32_t name_char(const struct lw_login *l, uint32_t cp) {
    if (cp >= 'A' && cp <= 'Z')
        cp += 'a' - 'A';
    const bool letter = cp >= 'a' && cp <= 'z';
    const bool other = (cp >= '0' && cp <= '9') || cp == '-' || cp == '_';
    return l->login_len < LW_NAME_MAX && (letter || (other && l->login_len > 0)) ? cp : 0;
}

void lw_login_again(struct lw_login *l, const char *why) {
    wipe_pass(l);
    l->field = LW_FIELD_PASSWORD;
    l->failures++;
    snprintf(l->msg, sizeof l->msg, "%s", why);
}

void lw_login_ask_new(struct lw_login *l, const char *why) {
    wipe_fresh(l);
    l->change = true;
    l->field = LW_FIELD_NEW;
    l->last = LW_EV_TO_NEW;
    snprintf(l->msg, sizeof l->msg, "%s", why);
}

/* A key on the new password or its repeat. */
static enum lw_action change_key(struct lw_login *l, enum lw_key key, uint32_t cp) {
    bool repeat = l->field == LW_FIELD_REPEAT;
    char *buf = repeat ? l->again : l->fresh;
    size_t *len = repeat ? &l->again_len : &l->fresh_len;
    switch (key) {
    case LW_KEY_CHAR:
        lw_text_append(buf, len, LW_NEW_PASS_MAX, cp);
        return LW_NONE; /* no echo */
    case LW_KEY_BACKSPACE:
        if (repeat && !*len) {
            lw_login_ask_new(l, "");
            return LW_REDRAW;
        }
        if (l->first && !*len) {
            l->field = LW_FIELD_LOGIN;
            l->msg[0] = 0;
            l->last = LW_EV_TO_LOGIN;
            return LW_REDRAW;
        }
        lw_text_erase(buf, len);
        return LW_NONE;
    case LW_KEY_ENTER:
        if (!*len)
            return LW_NONE;
        if (!repeat) {
            l->field = LW_FIELD_REPEAT;
            l->msg[0] = 0;
            l->last = LW_EV_TO_REPEAT;
            return LW_REDRAW;
        }
        if (strcmp(l->fresh, l->again) != 0) {
            lw_login_ask_new(l, "the passwords differ, type the new one again");
            return LW_REDRAW;
        }
        l->field = LW_FIELD_BUSY;
        l->last = LW_EV_SUBMIT;
        return LW_CHANGE;
    case LW_KEY_ESCAPE:
        break;
    }
    return LW_NONE;
}

bool lw_form_key(enum lw_keycode code, enum lw_key *key) {
    switch (code) {
    case LW_K_CHAR: *key = LW_KEY_CHAR; return true;
    case LW_K_ENTER: *key = LW_KEY_ENTER; return true;
    case LW_K_BACKSPACE: *key = LW_KEY_BACKSPACE; return true;
    case LW_K_ESCAPE:
    case LW_K_CANCEL: *key = LW_KEY_ESCAPE; return true;
    default: return false;
    }
}

enum lw_action lw_login_key(struct lw_login *l, enum lw_key key, uint32_t cp) {
    l->last = LW_EV_NONE;
    switch (l->field) {
    case LW_FIELD_BUSY:
        return LW_NONE;
    case LW_FIELD_NEW:
    case LW_FIELD_REPEAT:
        if (key != LW_KEY_ESCAPE)
            return change_key(l, key, cp);
        break;
    case LW_FIELD_LOGIN:
        switch (key) {
        case LW_KEY_CHAR:
            if (l->first)
                cp = name_char(l, cp);
            if (cp == ' ' || !lw_text_append(l->login, &l->login_len, LW_LOGIN_MAX, cp))
                return LW_NONE;
            l->msg[0] = 0;
            l->last = LW_EV_ECHO;
            return LW_ECHO;
        case LW_KEY_BACKSPACE:
            if (!l->login_len)
                return LW_NONE;
            lw_text_erase(l->login, &l->login_len);
            l->last = LW_EV_ERASE;
            return LW_REDRAW;
        case LW_KEY_ENTER:
            if (!l->login_len)
                return LW_NONE;
            if (l->first) {
                lw_login_ask_new(l, "");
                return LW_REDRAW;
            }
            l->field = LW_FIELD_PASSWORD;
            l->msg[0] = 0;
            l->last = LW_EV_TO_PASSWORD;
            return LW_REDRAW;
        case LW_KEY_ESCAPE:
            break;
        }
        break;
    case LW_FIELD_PASSWORD:
        switch (key) {
        case LW_KEY_CHAR:
            (void)lw_text_append(l->pass, &l->pass_len, LW_PASS_MAX, cp);
            return LW_NONE; /* no echo: nothing on screen changes */
        case LW_KEY_BACKSPACE:
            if (l->pass_len) {
                lw_text_erase(l->pass, &l->pass_len);
                return LW_NONE;
            }
            if (l->fixed)
                return LW_NONE;
            l->field = LW_FIELD_LOGIN;
            l->last = LW_EV_TO_LOGIN;
            return LW_REDRAW;
        case LW_KEY_ENTER:
            l->field = LW_FIELD_BUSY;
            l->last = LW_EV_SUBMIT;
            return LW_SUBMIT;
        case LW_KEY_ESCAPE:
            break;
        }
        break;
    }
    /* Escape: start over. */
    wipe_pass(l);
    l->last = LW_EV_RESET;
    l->msg[0] = 0;
    if (l->fixed) {
        l->field = LW_FIELD_PASSWORD;
        return LW_CANCEL;
    }
    memset(l->login, 0, sizeof l->login);
    l->login_len = 0;
    l->field = LW_FIELD_LOGIN;
    return LW_REDRAW;
}

void lw_login_wipe(struct lw_login *l) {
    wipe_pass(l);
}

void lw_login_result(struct lw_login *l, bool ok) {
    unsigned failures = ok ? 0 : l->failures + 1;
    lw_login_init(l);
    l->failures = failures;
    if (!ok)
        snprintf(l->msg, sizeof l->msg, "login incorrect");
}
