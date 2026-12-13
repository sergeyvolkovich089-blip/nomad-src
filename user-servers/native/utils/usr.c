/* usr: the user accounts, over SRV.Auth's user plane (proto/users.nidl).
 *
 * The same words the graphical settings speak; the store itself is
 * SRV.Auth's and nobody else sees it. Every change carries the acting
 * user's own name and password: the server checks them each time.
 *
 *   usr                                  the user list
 *   usr add NAME PASSWORD ADMIN ADMINPASS
 *   usr passwd NAME NEWPASS ACTOR ACTORPASS   (ACTOR = NAME: the old one)
 *   usr del NAME ADMIN ADMINPASS
 *   usr lock|unlock NAME ADMIN ADMINPASS
 *   usr admin|noadmin NAME ADMIN ADMINPASS
 *   usr settings
 *
 * The passwords ride argv for now (a pad command has no input line);
 * the graphical settings are the main client. */
#include "utils.h"
#include "user_service.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/proto/users.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Clear of the pad ring and the process manager's. */
#define USERS_RING_VA UINT64_C(0x650000000000)
#define USERS_FRAME_VA UINT64_C(0x650000100000)

const char *users_status(int64_t s) {
    if (s < 0)
        return "SRV.Auth does not answer";
    switch (s) {
    case NM_USERS_OK: return "ok";
    case NM_USERS_E_NO_STORE: return "the user store is not available (no root volume yet, or a remote source)";
    case NM_USERS_E_DENIED: return "denied: wrong password, or not an administrator";
    case NM_USERS_E_EXISTS: return "the name or uid is taken";
    case NM_USERS_E_NO_USER: return "no such user";
    case NM_USERS_E_WEAK_PASSWORD: return "the password is too short";
    case NM_USERS_E_LAST_ADMIN: return "that would leave no administrator";
    case NM_USERS_E_LOCKED: return "locked out after failed attempts; try later";
    case NM_USERS_E_BAD_FIELD: return "a malformed field (names: a-z, 0-9, _ and -, a letter first)";
    case NM_USERS_E_FULL: return "the user store is full";
    case NM_USERS_E_IO: return "the user store could not be written";
    default: return "the server refused";
    }
}

static int copy_field(uint8_t *field, size_t cap, const char *s) {
    size_t n = strlen(s);
    if (n >= cap)
        return -1;
    memset(field, 0, cap);
    memcpy(field, s, n);
    return 0;
}

void users_field_text(char *out, size_t cap, const uint8_t *field, size_t len) {
    size_t n = 0;
    while (n < len && field[n] && n + 1 < cap) {
        out[n] = (char)field[n];
        n++;
    }
    out[n] = 0;
}

int users_open(struct nm_session *session) {
    return nm_users_open(session, USERS_RING_VA);
}

void users_wipe(void *data, size_t len) {
    volatile unsigned char *byte = data;
    while (len--)
        *byte++ = 0;
}

const char *users_state(const struct nm_users_user_info *info) {
    if (info->flags & NM_USERS_FLAG_LOCKED) return "locked";
    if (info->flags & NM_USERS_FLAG_LOCKED_OUT) return "locked out";
    if (info->flags & NM_USERS_FLAG_MUST_CHANGE) return "must change password";
    return "active";
}

int64_t users_next(struct nm_session *session, uint64_t *cursor, struct nm_users_user_info *info) {
    uint8_t frame[NM_USERS_USER_INFO_LEN] = {0};
    uint64_t reply[2];
    int64_t status = nm_users_call(session, NM_USERS_OP_USER_LIST, *cursor, 0, frame,
                                   sizeof frame, USERS_FRAME_VA, reply);
    if (status == NM_USERS_OK) {
        if (!nm_users_user_info_decode(info, frame, sizeof frame))
            return -1;
        *cursor = reply[0];
    }
    return status;
}

int64_t users_get_settings(struct nm_session *session, struct nm_users_settings *settings) {
    uint8_t frame[NM_USERS_SETTINGS_LEN] = {0};
    int64_t status = nm_users_call(session, NM_USERS_OP_SETTINGS_GET, 0, 0, frame,
                                   sizeof frame, USERS_FRAME_VA, nullptr);
    return status == NM_USERS_OK && !nm_users_settings_decode(settings, frame, sizeof frame) ? -1 : status;
}

int64_t users_set_settings(struct nm_session *session, struct nm_users_settings *settings) {
    uint8_t frame[NM_USERS_SETTINGS_LEN];
    nm_users_settings_encode(settings, frame, sizeof frame);
    int64_t status = nm_users_call(session, NM_USERS_OP_SETTINGS_SET, 0, 0, frame,
                                   sizeof frame, USERS_FRAME_VA, nullptr);
    users_wipe(frame, sizeof frame);
    users_wipe(settings, sizeof *settings);
    return status;
}

int64_t users_change(struct nm_session *session, uint64_t op, uint64_t uid, uint64_t fields,
                     struct nm_users_user_edit *edit, uint64_t *created) {
    uint8_t frame[NM_USERS_USER_EDIT_LEN];
    nm_users_user_edit_encode(edit, frame, sizeof frame);
    uint64_t reply[2];
    int64_t status = nm_users_call(session, op, uid, fields, frame, sizeof frame, USERS_FRAME_VA, reply);
    if (created && status == NM_USERS_OK)
        *created = reply[0];
    users_wipe(frame, sizeof frame);
    users_wipe(edit, sizeof *edit);
    return status;
}

/* The uid of `name` (the list walk), or -1. */
static int64_t uid_of(struct nm_session *s, const char *name, struct nm_users_user_info *found) {
    uint64_t cursor = 0;
    for (unsigned guard = 0; guard < 4096; guard++) {
        struct nm_users_user_info info;
        if (users_next(s, &cursor, &info) != NM_USERS_OK)
            return -1;
        char n[33];
        users_field_text(n, sizeof n, info.name, sizeof info.name);
        if (strcmp(n, name) == 0) {
            if (found)
                *found = info;
            return info.uid;
        }
        if (cursor == 0)
            return -1;
    }
    return -1;
}

static int list(struct pad *out, struct nm_session *s) {
    static const char *const head[] = {"UID", "NAME", "DISPLAY NAME", "STATE", "ADMIN"};
    pad_table_begin(out, 5, head);
    pad_table_align(out, 0, PAD_RIGHT);
    uint64_t cursor = 0;
    for (unsigned guard = 0; guard < 4096; guard++) {
        struct nm_users_user_info info;
        int64_t st = users_next(s, &cursor, &info);
        if (st == NM_USERS_E_NO_USER)
            break;
        if (st != NM_USERS_OK) {
            pad_table_end(out);
            pad_text(out, PAD_ERROR, "usr: %s", users_status(st));
            return 1;
        }
        char uid[16], name[33], display[65];
        snprintf(uid, sizeof uid, "%u", (unsigned)info.uid);
        users_field_text(name, sizeof name, info.name, sizeof info.name);
        users_field_text(display, sizeof display, info.display, sizeof info.display);
        const char *state = users_state(&info);
        const char *admin = (info.rights & NM_USERS_RIGHT_USERS) ? "yes" : "";
        const char *const cells[] = {uid, name, display, state, admin};
        pad_table_row(out, cells);
        if (cursor == 0)
            break;
    }
    pad_table_end(out);
    return 0;
}

static int settings(struct pad *out, struct nm_session *s) {
    struct nm_users_settings v;
    int64_t st = users_get_settings(s, &v);
    if (st != NM_USERS_OK) {
        pad_text(out, PAD_ERROR, "usr: %s", users_status(st));
        return 1;
    }
    char source[17];
    users_field_text(source, sizeof source, v.source, sizeof v.source);
    pad_text(out, PAD_NORMAL, "source %s, shortest password %u, lockout after %u failures for %u s, %u hash rounds",
             source, (unsigned)v.min_password, (unsigned)v.lockout_attempts, (unsigned)v.lockout_seconds,
             (unsigned)v.hash_iterations);
    return 0;
}

static int change(struct pad *out, struct nm_session *s, uint64_t op, uint64_t a, uint64_t b,
                  struct nm_users_user_edit *e, const char *what) {
    uint64_t created = 0;
    int64_t st = users_change(s, op, a, b, e, &created);
    if (st != NM_USERS_OK) {
        pad_text(out, PAD_ERROR, "usr: %s", users_status(st));
        return 1;
    }
    if (op == NM_USERS_OP_USER_ADD)
        pad_text(out, PAD_STRONG, "usr: %s, uid %u", what, (unsigned)created);
    else
        pad_text(out, PAD_STRONG, "usr: %s", what);
    return 0;
}

static int usage(struct pad *out) {
    pad_text(out, PAD_ERROR,
             "usage: usr [list | settings | add NAME PASSWORD ADMIN ADMINPASS | passwd NAME NEWPASS ACTOR ACTORPASS"
             " | del|lock|unlock|admin|noadmin NAME ADMIN ADMINPASS]");
    return 2;
}

int usr(struct pad *out, int argc, char **argv) {
    struct nm_session s;
    if (users_open(&s) != 0) {
        pad_text(out, PAD_ERROR, "usr: no SRV.Auth door (the manifest grants service \"auth\")");
        return 1;
    }
    int rc;
    const char *cmd = argc > 0 ? argv[0] : "list";
    struct nm_users_user_edit e;
    memset(&e, 0, sizeof e);
    if (strcmp(cmd, "list") == 0 && argc <= 1) {
        rc = list(out, &s);
    } else if (strcmp(cmd, "settings") == 0 && argc == 1) {
        rc = settings(out, &s);
    } else if (strcmp(cmd, "add") == 0 && argc == 5) {
        if (copy_field(e.name, sizeof e.name, argv[1]) || copy_field(e.password, sizeof e.password, argv[2]) ||
            copy_field(e.actor, sizeof e.actor, argv[3]) ||
            copy_field(e.actor_password, sizeof e.actor_password, argv[4])) {
            rc = usage(out);
        } else {
            copy_field(e.display, sizeof e.display, argv[1]);
            rc = change(out, &s, NM_USERS_OP_USER_ADD, 0, 0, &e, "added");
        }
    } else if (argc == 4 || (strcmp(cmd, "passwd") == 0 && argc == 5)) {
        int passwd = strcmp(cmd, "passwd") == 0;
        const char *actor = argv[passwd ? 3 : 2], *actor_pass = argv[passwd ? 4 : 3];
        struct nm_users_user_info info;
        int64_t uid = uid_of(&s, argv[1], &info);
        if (uid < 0) {
            pad_text(out, PAD_ERROR, "usr: %s: no such user", argv[1]);
            rc = 1;
        } else if (copy_field(e.actor, sizeof e.actor, actor) ||
                   copy_field(e.actor_password, sizeof e.actor_password, actor_pass) ||
                   (passwd && copy_field(e.password, sizeof e.password, argv[2]))) {
            rc = usage(out);
        } else if (passwd) {
            rc = change(out, &s, NM_USERS_OP_USER_PASSWORD, (uint64_t)uid, 0, &e, "password changed");
        } else if (strcmp(cmd, "del") == 0) {
            rc = change(out, &s, NM_USERS_OP_USER_REMOVE, (uint64_t)uid, 0, &e, "removed");
        } else if (strcmp(cmd, "lock") == 0 || strcmp(cmd, "unlock") == 0) {
            e.flags = strcmp(cmd, "lock") == 0 ? (uint32_t)NM_USERS_FLAG_LOCKED : 0;
            rc = change(out, &s, NM_USERS_OP_USER_UPDATE, (uint64_t)uid, NM_USERS_FIELD_FLAGS, &e,
                        e.flags ? "locked" : "unlocked");
        } else if (strcmp(cmd, "admin") == 0 || strcmp(cmd, "noadmin") == 0) {
            e.rights = strcmp(cmd, "admin") == 0 ? info.rights | (uint32_t)NM_USERS_RIGHT_USERS
                                                 : info.rights & ~(uint32_t)NM_USERS_RIGHT_USERS;
            rc = change(out, &s, NM_USERS_OP_USER_UPDATE, (uint64_t)uid, NM_USERS_FIELD_RIGHTS, &e,
                        "rights changed");
        } else {
            rc = usage(out);
        }
    } else {
        rc = usage(out);
    }
    memset(&e, 0, sizeof e);
    nm_session_close(&s);
    return rc;
}

/* chpass NAME OLDPASS NEWPASS: the user changes their own password. The
 * actor is the user themselves, the actor password the old one — the
 * server's own rule for a self-change (usr passwd NAME NEW NAME OLD). */
int chpass(struct pad *out, int argc, char **argv) {
    if (argc != 3) {
        pad_text(out, PAD_ERROR, "usage: chpass NAME OLDPASS NEWPASS");
        return 2;
    }
    struct nm_session s;
    if (users_open(&s) != 0) {
        pad_text(out, PAD_ERROR, "chpass: no SRV.Auth door (the manifest grants service \"auth\")");
        return 1;
    }
    struct nm_users_user_edit e;
    memset(&e, 0, sizeof e);
    int rc;
    int64_t uid = uid_of(&s, argv[0], nullptr);
    if (uid < 0) {
        pad_text(out, PAD_ERROR, "chpass: %s: no such user", argv[0]);
        rc = 1;
    } else if (copy_field(e.actor, sizeof e.actor, argv[0]) ||
               copy_field(e.actor_password, sizeof e.actor_password, argv[1]) ||
               copy_field(e.password, sizeof e.password, argv[2])) {
        pad_text(out, PAD_ERROR, "chpass: a name or password is too long");
        rc = 2;
    } else {
        rc = change(out, &s, NM_USERS_OP_USER_PASSWORD, (uint64_t)uid, 0, &e, "password changed");
    }
    memset(&e, 0, sizeof e);
    nm_session_close(&s);
    return rc;
}
