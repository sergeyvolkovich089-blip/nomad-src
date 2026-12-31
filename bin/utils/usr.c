/* usr: the user accounts, over SRV.Auth's user plane (include/proto/users.nidl).
 *
 * The same words the graphical settings speak; the store itself is
 * SRV.Auth's and nobody else sees it. Every change carries the acting
 * user's own name and password: the server checks them each time.
 *
 *   usr                          the user list
 *   usr settings                 the password policy
 *   usr add NAME                 a new account (its password is asked)
 *   usr passwd NAME
 *   usr del|lock|unlock NAME
 *   usr expire|noexpire NAME     a new password at the next logon
 *   usr admin|noadmin NAME
 *   usr rights NAME [SERVICE...] the services the account's programs may use
 *
 * A change is made as $USER; `--as NAME` acts as someone else. Passwords
 * are typed on the console's input line, unseen: argv is echoed to the
 * transcript and readable by other programs. */
#include "utils.h"
#include "user_service.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/padconsole.h>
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
    case NM_USERS_E_LOCKED: return "locked out after failed attempts; try later, or log on at the console";
    case NM_USERS_E_BAD_FIELD: return "a malformed field (names: a-z, 0-9, _ and -, a letter first, 15 at most)";
    case NM_USERS_E_FULL: return "the user store is full";
    case NM_USERS_E_SAME_PASSWORD: return "that is the old password, choose another";
    case NM_USERS_E_MUST_CHANGE: return "your own password has expired: change it first (chpass)";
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

int64_t users_watch(struct nm_session *session) {
    int64_t chan = nomad_ipc_channel_create(16);
    if (chan < 0)
        return -1;
    int64_t notify = nomad_cap_mint((uint64_t)chan, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    uint64_t data[4] = {NM_USERS_OP_WATCH, 1, 0, 0}, reply[4];
    uint64_t caps[4] = {(uint64_t)notify, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    if (notify >= 0 && nm_session_call(session, data, caps, nullptr, reply, nullptr) == 0 &&
        reply[1] == NM_USERS_OK)
        return chan;
    (void)nomad_ipc_channel_close((uint64_t)chan, NOMAD_CAP_OWNED);
    (void)nomad_cap_destroy_owned((uint64_t)chan);
    return -1;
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

static const struct { const char *name; uint32_t bit; } services[] = {
    {"fs", NM_USERS_RIGHT_FS},           {"net", NM_USERS_RIGHT_NET},
    {"timer", NM_USERS_RIGHT_TIMER},     {"auth", NM_USERS_RIGHT_AUTH},
    {"media", NM_USERS_RIGHT_MEDIA},     {"devices", NM_USERS_RIGHT_DEVICES},
    {"wayland", NM_USERS_RIGHT_WAYLAND}, {"pkg", NM_USERS_RIGHT_PKG},
    {"install", NM_USERS_RIGHT_INSTALL},
};
#define SERVICES (sizeof services / sizeof services[0])

void users_rights_text(char *out, size_t cap, uint32_t rights) {
    size_t n = 0;
    out[0] = 0;
    for (size_t i = 0; i < SERVICES; i++) {
        if (!(rights & services[i].bit))
            continue;
        int k = snprintf(out + n, cap - n, "%s%s", n ? " " : "", services[i].name);
        if (k < 0 || (size_t)k >= cap - n)
            return;
        n += (size_t)k;
    }
}

bool users_rights_parse(const char *text, uint32_t *rights) {
    uint32_t got = 0;
    for (;;) {
        text += strspn(text, " ,");
        size_t n = strcspn(text, " ,");
        if (n == 0)
            break;
        size_t i = 0;
        while (i < SERVICES && (strlen(services[i].name) != n || memcmp(services[i].name, text, n) != 0))
            i++;
        if (i == SERVICES)
            return false;
        got |= services[i].bit;
        text += n;
    }
    *rights = (*rights & ~(uint32_t)NM_USERS_RIGHTS_SERVICES) | got;
    return got != 0;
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
    static const char *const head[] = {"UID", "NAME", "DISPLAY NAME", "STATE", "ADMIN", "SERVICES"};
    pad_table_begin(out, 6, head);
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
        char rights[64];
        users_rights_text(rights, sizeof rights, info.rights);
        const char *const cells[] = {uid, name, display, state, admin, rights};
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

static int change(struct pad *out, struct nm_session *s, uint64_t op, uint64_t uid, uint64_t fields,
                  struct nm_users_user_edit *e, const char *cmd, const char *what) {
    uint64_t created = 0;
    int64_t st = users_change(s, op, uid, fields, e, &created);
    if (st != NM_USERS_OK) {
        pad_text(out, PAD_ERROR, "%s: %s", cmd, users_status(st));
        return 1;
    }
    if (op == NM_USERS_OP_USER_ADD)
        pad_text(out, PAD_STRONG, "%s: %s, uid %u", cmd, what, (unsigned)created);
    else
        pad_text(out, PAD_STRONG, "%s: %s", cmd, what);
    return 0;
}

/* A password typed on the console's input line. */
static bool ask(struct pad *out, const char *cmd, const char *prompt, uint8_t field[64]) {
    int n = pad_console_ask(out, prompt, true, (char *)field, 64);
    if (n > 0)
        return true;
    if (n == -1)
        pad_text(out, PAD_ERROR, "%s: passwords are asked on the console only", cmd);
    else
        pad_text(out, PAD_DIM, "%s: cancelled", cmd);
    return false;
}

static bool ask_proof(struct pad *out, const char *cmd, struct nm_users_user_edit *e, const char *actor) {
    char prompt[64];
    if (copy_field(e->actor, sizeof e->actor, actor)) {
        pad_text(out, PAD_ERROR, "%s: %s: no such user", cmd, actor);
        return false;
    }
    snprintf(prompt, sizeof prompt, "password of %s: ", actor);
    return ask(out, cmd, prompt, e->actor_password);
}

static bool ask_new(struct pad *out, const char *cmd, struct nm_users_user_edit *e, const char *name) {
    char prompt[64];
    uint8_t again[64] = {0};
    snprintf(prompt, sizeof prompt, "new password for %s: ", name);
    bool got = ask(out, cmd, prompt, e->password) && ask(out, cmd, "repeat it: ", again);
    bool same = got && strcmp((char *)e->password, (char *)again) == 0;
    if (got && !same)
        pad_text(out, PAD_ERROR, "%s: the passwords differ", cmd);
    users_wipe(again, sizeof again);
    return same;
}

static int usage(struct pad *out) {
    pad_text(out, PAD_ERROR, "usage: usr [list | settings | who | log | logoff SESSION]");
    pad_text(out, PAD_ERROR, "       usr add|passwd|del|lock|unlock|expire|noexpire|admin|noadmin NAME [--as ADMIN]");
    pad_text(out, PAD_ERROR, "       usr rights NAME [fs net timer auth media devices wayland pkg] [--as ADMIN]");
    return 2;
}

/* What a command changes: the operation and, for an update, the bits it
 * sets and clears in the account's own flags or rights. */
static const struct action {
    const char *name, *done;
    uint64_t op, fields;
    uint32_t set, clear;
} actions[] = {
    {"add", "added", NM_USERS_OP_USER_ADD, 0, 0, 0},
    {"passwd", "password changed", NM_USERS_OP_USER_PASSWORD, 0, 0, 0},
    {"del", "removed", NM_USERS_OP_USER_REMOVE, 0, 0, 0},
    {"lock", "locked", NM_USERS_OP_USER_UPDATE, NM_USERS_FIELD_FLAGS, NM_USERS_FLAG_LOCKED, 0},
    {"unlock", "unlocked", NM_USERS_OP_USER_UPDATE, NM_USERS_FIELD_FLAGS, 0, NM_USERS_FLAG_LOCKED},
    {"expire", "a new password is asked at the next logon", NM_USERS_OP_USER_UPDATE, NM_USERS_FIELD_FLAGS,
     NM_USERS_FLAG_MUST_CHANGE, 0},
    {"noexpire", "the password stays valid", NM_USERS_OP_USER_UPDATE, NM_USERS_FIELD_FLAGS, 0,
     NM_USERS_FLAG_MUST_CHANGE},
    {"admin", "administers accounts now", NM_USERS_OP_USER_UPDATE, NM_USERS_FIELD_RIGHTS, NM_USERS_RIGHT_USERS, 0},
    {"noadmin", "no longer administers accounts", NM_USERS_OP_USER_UPDATE, NM_USERS_FIELD_RIGHTS, 0,
     NM_USERS_RIGHT_USERS},
    {"rights", "services changed", NM_USERS_OP_USER_UPDATE, NM_USERS_FIELD_RIGHTS, 0, 0},
};

static int account(struct pad *out, struct nm_session *s, const struct action *act, const char *name, int words,
                   char **word, const char *actor) {
    struct nm_users_user_info info = {0};
    bool add = act->op == NM_USERS_OP_USER_ADD;
    int64_t uid = uid_of(s, name, &info);
    if (uid < 0 && !add) {
        pad_text(out, PAD_ERROR, "usr: %s: no such user", name);
        return 1;
    }
    if (!actor || !actor[0]) {
        pad_text(out, PAD_ERROR, "usr: who acts? (--as ADMIN)");
        return 2;
    }
    struct nm_users_user_edit e = {0};
    e.rights = info.rights;
    e.flags = info.flags & (uint32_t)(NM_USERS_FLAG_LOCKED | NM_USERS_FLAG_MUST_CHANGE);
    if (act->fields == NM_USERS_FIELD_FLAGS)
        e.flags = (e.flags | act->set) & ~act->clear;
    if (act->fields == NM_USERS_FIELD_RIGHTS)
        e.rights = (e.rights | act->set) & ~act->clear;
    if (words) {
        char text[128] = "";
        for (int i = 0; i < words && strlen(text) + strlen(word[i]) + 2 < sizeof text; i++)
            strcat(strcat(text, word[i]), " ");
        if (!users_rights_parse(text, &e.rights)) {
            users_rights_text(text, sizeof text, (uint32_t)NM_USERS_RIGHTS_SERVICES);
            pad_text(out, PAD_ERROR, "usr: the services are: %s", text);
            return 2;
        }
    }
    int rc = 1;
    if (add && (copy_field(e.name, sizeof e.name, name) || copy_field(e.display, sizeof e.display, name))) {
        pad_text(out, PAD_ERROR, "usr: %s", users_status(NM_USERS_E_BAD_FIELD));
    } else if (ask_proof(out, "usr", &e, actor) &&
               (!(add || act->op == NM_USERS_OP_USER_PASSWORD) || ask_new(out, "usr", &e, name))) {
        rc = change(out, s, act->op, add ? 0 : (uint64_t)uid, act->fields, &e, "usr", act->done);
    }
    users_wipe(&e, sizeof e);
    return rc;
}

const char *users_event(uint32_t kind) {
    static const char *const events[] = {"unknown", "logon", "logoff", "logon failed", "proof failed",
        "locked out", "account added", "account changed", "account removed", "password changed",
        "settings changed", "session ended"};
    return kind < sizeof events / sizeof events[0] ? events[kind] : events[0];
}

void users_origin_text(char *out, size_t cap, uint32_t pid) {
    if (pid)
        snprintf(out, cap, "pid %u", (unsigned)pid);
    else
        snprintf(out, cap, "console");
}

void users_actor_text(char *out, size_t cap, uint32_t actor) {
    if (actor == NM_USERS_LOG_NOBODY)
        snprintf(out, cap, "-");
    else
        snprintf(out, cap, "uid %u", (unsigned)actor);
}

int64_t users_session_next(struct nm_session *s, uint64_t *cursor, struct nm_users_session_info *info) {
    uint8_t frame[NM_USERS_SESSION_INFO_LEN] = {0};
    uint64_t reply[2];
    int64_t status = nm_users_call(s, NM_USERS_OP_SESSION_LIST, *cursor, 0, frame, sizeof frame, USERS_FRAME_VA, reply);
    if (status == NM_USERS_OK) {
        if (!nm_users_session_info_decode(info, frame, sizeof frame))
            return NM_USERS_E_BAD_FRAME;
        *cursor = reply[0];
    }
    return status;
}

int64_t users_log_page(struct nm_session *s, uint64_t *cursor, const struct nm_users_user_edit *proof,
                       struct nm_users_log_record records[USERS_LOG_PAGE], size_t *count) {
    uint8_t frame[4096] = {0};
    uint64_t reply[2];
    nm_users_user_edit_encode(proof, frame, sizeof frame);
    int64_t status = nm_users_call(s, NM_USERS_OP_LOG_READ, *cursor, 0, frame, sizeof frame, USERS_FRAME_VA, reply);
    *count = 0;
    if (status == NM_USERS_OK) {
        if (reply[0] > USERS_LOG_PAGE)
            status = NM_USERS_E_BAD_FRAME;
        while (status == NM_USERS_OK && *count < reply[0]) {
            if (!nm_users_log_record_decode(&records[*count], frame + *count * NM_USERS_LOG_RECORD_LEN,
                                            NM_USERS_LOG_RECORD_LEN))
                status = NM_USERS_E_BAD_FRAME;
            else
                ++*count;
        }
        *cursor = reply[1];
    }
    users_wipe(frame, sizeof frame);
    return status;
}

static int session_command(struct pad *out, struct nm_session *s, const char *cmd,
                           const char *arg, const char *actor) {
    uint64_t cursor = 0;
    int64_t status = NM_USERS_OK;
    struct nm_users_user_edit proof = {0};
    if (strcmp(cmd, "logoff") == 0) {
        for (const char *digit = arg; *digit; ++digit) {
            if (*digit < '0' || *digit > '9' || cursor > (UINT64_MAX - (*digit - '0')) / 10)
                return usage(out);
            cursor = cursor * 10 + (*digit - '0');
        }
        if (!cursor)
            return usage(out);
    }
    bool who = strcmp(cmd, "who") == 0;
    if (!who && (!actor || !ask_proof(out, "usr", &proof, actor))) {
        users_wipe(&proof, sizeof proof);
        return 1;
    }
    if (arg)
        return change(out, s, NM_USERS_OP_SESSION_END, cursor, 0, &proof, "usr", "session ended");
    do {
        if (who) {
            struct nm_users_session_info info;
            status = users_session_next(s, &cursor, &info);
            if (status == NM_USERS_OK) {
                char origin[32];
                users_origin_text(origin, sizeof origin, info.pid);
                pad_text(out, PAD_NORMAL, "%llu %.16s since %llu %s", (unsigned long long)info.id,
                         (char *)info.name, (unsigned long long)info.since, origin);
            }
        } else {
            struct nm_users_log_record records[USERS_LOG_PAGE];
            size_t count;
            status = users_log_page(s, &cursor, &proof, records, &count);
            for (size_t i = 0; i < count; ++i) {
                const struct nm_users_log_record *row = &records[i];
                char actor_text[32];
                users_actor_text(actor_text, sizeof actor_text, row->actor);
                pad_text(out, PAD_NORMAL, "%llu %.16s uid %u %s by %s detail %u",
                         (unsigned long long)row->time, (char *)row->name, row->uid,
                         users_event(row->kind), actor_text, row->detail);
            }
        }
    } while (status == NM_USERS_OK && cursor);
    users_wipe(&proof, sizeof proof);
    if (status == NM_USERS_OK || (who && status == NM_USERS_E_NO_USER))
        return 0;
    pad_text(out, PAD_ERROR, "usr: %s", users_status(status));
    return 1;
}

int usr(struct pad *out, int argc, char **argv) {
    const char *actor = getenv("USER");
    if (argc >= 2 && strcmp(argv[argc - 2], "--as") == 0) {
        actor = argv[argc - 1];
        argc -= 2;
    }
    const char *cmd = argc > 0 ? argv[0] : "list";
    const struct action *act = nullptr;
    for (size_t i = 0; i < sizeof actions / sizeof actions[0]; i++)
        if (strcmp(cmd, actions[i].name) == 0)
            act = &actions[i];
    bool rights = act && strcmp(cmd, "rights") == 0;
    bool plain = argc <= 1 && (strcmp(cmd, "list") == 0 || strcmp(cmd, "settings") == 0);
    bool sessions = (argc == 1 && (!strcmp(cmd, "who") || !strcmp(cmd, "log"))) ||
                    (argc == 2 && !strcmp(cmd, "logoff"));
    if (!sessions && !plain && (!act || (rights ? argc < 2 : argc != 2)))
        return usage(out);
    struct nm_session s;
    if (users_open(&s) != 0) {
        pad_text(out, PAD_ERROR, "usr: no SRV.Auth door (the manifest grants service \"auth\")");
        return 1;
    }
    int rc;
    struct nm_users_user_info info;
    if (sessions) {
        rc = session_command(out, &s, cmd, argc == 2 ? argv[1] : nullptr, actor);
    } else if (plain) {
        rc = strcmp(cmd, "list") == 0 ? list(out, &s) : settings(out, &s);
    } else if (rights && argc == 2) {
        char text[64];
        rc = uid_of(&s, argv[1], &info) < 0;
        if (rc) {
            pad_text(out, PAD_ERROR, "usr: %s: no such user", argv[1]);
        } else {
            users_rights_text(text, sizeof text, info.rights);
            pad_text(out, PAD_NORMAL, "%s", text);
        }
    } else {
        rc = account(out, &s, act, argv[1], argc - 2, argv + 2, actor);
    }
    nm_session_close(&s);
    return rc;
}

/* chpass [NAME]: the user changes their own password ($USER's without a
 * name). The actor is the user themselves, the proof the old password. */
int chpass(struct pad *out, int argc, char **argv) {
    const char *name = argc == 1 ? argv[0] : getenv("USER");
    if (argc > 1 || !name || !name[0]) {
        pad_text(out, PAD_ERROR, "usage: chpass [NAME]");
        return 2;
    }
    struct nm_session s;
    if (users_open(&s) != 0) {
        pad_text(out, PAD_ERROR, "chpass: no SRV.Auth door (the manifest grants service \"auth\")");
        return 1;
    }
    struct nm_users_user_edit e = {0};
    int rc = 1;
    int64_t uid = uid_of(&s, name, nullptr);
    if (uid < 0)
        pad_text(out, PAD_ERROR, "chpass: %s: no such user", name);
    else if (ask_proof(out, "chpass", &e, name) && ask_new(out, "chpass", &e, name))
        rc = change(out, &s, NM_USERS_OP_USER_PASSWORD, (uint64_t)uid, 0, &e, "chpass", "password changed");
    users_wipe(&e, sizeof e);
    nm_session_close(&s);
    return rc;
}
