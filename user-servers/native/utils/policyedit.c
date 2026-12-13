#include "user_service.h"
#include "visual.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct account {
    uint32_t uid, gid, rights, flags;
    char name[33], display[65];
};

struct accounts {
    struct account *items;
    size_t count, capacity, selected, top;
    int64_t status;
};

static void read_accounts(struct nm_session *session, struct accounts *list) {
    uint32_t selected_uid = list->selected < list->count ? list->items[list->selected].uid : 0;
    list->count = 0;
    uint64_t cursor = 0;
    do {
        struct nm_users_user_info info;
        list->status = users_next(session, &cursor, &info);
        if (list->status == NM_USERS_E_NO_USER) {
            list->status = NM_USERS_OK;
            break;
        }
        if (list->status != NM_USERS_OK)
            break;
        if (list->count == list->capacity) {
            size_t capacity = list->capacity ? list->capacity * 2 : 16;
            struct account *items = realloc(list->items, capacity * sizeof *items);
            if (!items) {
                list->status = NM_USERS_E_FULL;
                break;
            }
            list->items = items;
            list->capacity = capacity;
        }
        struct account *item = &list->items[list->count++];
        *item = (struct account){.uid = info.uid, .gid = info.gid, .rights = info.rights, .flags = info.flags};
        users_field_text(item->name, sizeof item->name, info.name, sizeof info.name);
        users_field_text(item->display, sizeof item->display, info.display, sizeof info.display);
        if (info.uid == selected_uid)
            list->selected = list->count - 1;
    } while (cursor && list->count < 4096);
    if (cursor && list->status == NM_USERS_OK)
        list->status = NM_USERS_E_FULL;
    if (list->selected >= list->count)
        list->selected = list->count ? list->count - 1 : 0;
}

static void prompt_row(int row, int cols, const char *label, const char *value, size_t len, bool secret) {
    visual_row(row, VIS_TITLE);
    visual_text(label, cols);
    visual_row(row + 1, VIS_BODY);
    if (secret) {
        for (size_t i = 0; i < len && i < (size_t)cols; ++i)
            putchar('*');
    } else {
        visual_text(value, cols);
    }
    visual_row(row + 2, VIS_STATUS);
    visual_text(" Enter Accept   Esc Cancel", cols);
    fflush(stdout);
}

static bool prompt(const char *label, char *value, size_t cap, bool secret) {
    size_t len = strlen(value);
    for (;;) {
        int rows, cols;
        visual_size(&rows, &cols);
        if (rows < 3)
            return false;
        prompt_row(rows - 2, cols, label, value, len, secret);
        int key = visual_key(-1);
        if (key == 27 || key == 3 || key == VIS_EOF)
            return false;
        if (key == '\n' || key == '\r')
            return true;
        if (key == 8 || key == 127) {
            if (len) {
                do {
                    --len;
                } while (len && ((unsigned char)value[len] & 0xc0) == 0x80);
                users_wipe(value + len, cap - len);
            }
        } else if (key >= 32 && key <= 0x10ffff && (key < 127 || key >= 160)) {
            char bytes[4];
            size_t n = visual_encode((unsigned)key, bytes);
            if (n < cap - len) {
                memcpy(value + len, bytes, n);
                len += n;
                value[len] = 0;
            }
            if (secret)
                users_wipe(bytes, sizeof bytes);
        }
    }
}

static bool confirm(const char *message) {
    char answer[4] = {0};
    return prompt(message, answer, sizeof answer, false) && !strcmp(answer, "yes");
}

static bool proof(uint8_t actor[32], uint8_t password[64]) {
    const char *user = getenv("USER");
    if (user && strlen(user) < 32)
        strcpy((char *)actor, user);
    return prompt("Acting account", (char *)actor, 32, false) && actor[0] &&
           prompt("Acting account password", (char *)password, 64, true) && password[0];
}

static bool new_password(uint8_t password[64], const char **message) {
    char again[64] = {0};
    bool entered = prompt("New password", (char *)password, 64, true) && password[0] &&
                   prompt("Repeat new password", again, sizeof again, true);
    bool match = entered && !strcmp((char *)password, again);
    if (entered && !match)
        *message = "Passwords differ";
    users_wipe(again, sizeof again);
    return match;
}

static const char *account_action(struct nm_session *session, const struct account *target, int key) {
    struct nm_users_user_edit edit = {0};
    uint64_t op = NM_USERS_OP_USER_UPDATE, mask = 0, uid = target ? target->uid : 0;
    const char *message = "Cancelled";
    const char *success = "Account updated";
    char label[96];
    switch (key) {
    case 'a':
        op = NM_USERS_OP_USER_ADD;
        success = "Account created";
        // New console accounts can open files and change their own password.
        edit.rights = 1u | 8u;
        if (!prompt("New login name", (char *)edit.name, sizeof edit.name, false) || !edit.name[0])
            goto done;
        strcpy((char *)edit.display, (const char *)edit.name);
        if (!prompt("Display name", (char *)edit.display, sizeof edit.display, false) ||
            !new_password(edit.password, &message))
            goto done;
        break;
    case 'd':
        op = NM_USERS_OP_USER_REMOVE;
        success = "Account deleted";
        snprintf(label, sizeof label, "Delete account %s? Type yes to confirm", target->name);
        if (!confirm(label))
            goto done;
        break;
    case 'w':
        op = NM_USERS_OP_USER_PASSWORD;
        success = "Password changed";
        snprintf(label, sizeof label, "Change password for %s? Type yes to continue", target->name);
        if (!confirm(label) || !new_password(edit.password, &message))
            goto done;
        break;
    case 'l': {
        mask = NM_USERS_FIELD_FLAGS;
        bool locked = (target->flags & (NM_USERS_FLAG_LOCKED | NM_USERS_FLAG_LOCKED_OUT)) != 0;
        edit.flags = target->flags & NM_USERS_FLAG_MUST_CHANGE;
        if (!locked)
            edit.flags |= NM_USERS_FLAG_LOCKED;
        snprintf(label, sizeof label, "%s account %s? Type yes to confirm",
                 locked ? "Unlock" : "Lock", target->name);
        if (!confirm(label))
            goto done;
        break;
    }
    case 'm':
        mask = NM_USERS_FIELD_RIGHTS;
        edit.rights = target->rights ^ (uint32_t)NM_USERS_RIGHT_USERS;
        snprintf(label, sizeof label, "%s account admin rights for %s? Type yes to confirm",
                 (edit.rights & NM_USERS_RIGHT_USERS) ? "Grant" : "Remove", target->name);
        if (!confirm(label))
            goto done;
        break;
    case 'e':
        mask = NM_USERS_FIELD_DISPLAY;
        strcpy((char *)edit.display, target->display);
        snprintf(label, sizeof label, "Display name for %s", target->name);
        if (!prompt(label, (char *)edit.display, sizeof edit.display, false))
            goto done;
        break;
    default:
        goto done;
    }
    if (proof(edit.actor, edit.actor_password)) {
        int64_t status = users_change(session, op, uid, mask, &edit, nullptr);
        message = status == NM_USERS_OK ? success : users_status(status);
    }
done:
    users_wipe(&edit, sizeof edit);
    return message;
}

static const char *const policy_labels[] = {
    "Minimum password length",
    "Failed attempts before lockout (0 disables)",
    "Lockout duration (seconds)",
    "PBKDF2 rounds for new passwords",
};

static const char *edit_policy(struct nm_session *session, const struct nm_users_settings *current) {
    struct nm_users_settings draft = *current;
    uint32_t *fields[] = {&draft.min_password, &draft.lockout_attempts, &draft.lockout_seconds,
                          &draft.hash_iterations};
    const char *message = "Cancelled";
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        char value[16];
        snprintf(value, sizeof value, "%u", (unsigned)*fields[i]);
        if (!prompt(policy_labels[i], value, sizeof value, false))
            goto done;
        char *end;
        errno = 0;
        unsigned long n = strtoul(value, &end, 10);
        if (!value[0] || strspn(value, "0123456789") != strlen(value) || *end || errno || n > UINT32_MAX) {
            message = "Enter a whole number";
            goto done;
        }
        *fields[i] = (uint32_t)n;
    }
    if (proof(draft.actor, draft.actor_password)) {
        int64_t status = users_set_settings(session, &draft);
        message = status == NM_USERS_OK ? "Password policy updated" : users_status(status);
    }
done:
    users_wipe(&draft, sizeof draft);
    return message;
}

static void draw_policy(const struct nm_users_settings *settings, int64_t status, int cols) {
    visual_row(3, VIS_TITLE);
    visual_text(" Password and lockout policy", cols);
    if (status != NM_USERS_OK) {
        visual_row(5, VIS_BODY);
        visual_text(users_status(status), cols);
        return;
    }
    char source[17], line[80];
    users_field_text(source, sizeof source, settings->source, sizeof settings->source);
    snprintf(line, sizeof line, " Account source: %s", source);
    visual_row(4, VIS_DIM);
    visual_text(line, cols);
    const uint32_t values[] = {settings->min_password, settings->lockout_attempts,
                               settings->lockout_seconds, settings->hash_iterations};
    for (size_t i = 0; i < sizeof values / sizeof values[0]; ++i) {
        snprintf(line, sizeof line, " %8u   %s", (unsigned)values[i], policy_labels[i]);
        visual_row(5 + (int)i, VIS_BODY);
        visual_text(line, cols);
    }
}

static size_t draw_accounts(struct accounts *list, int rows, int cols) {
    size_t page = (size_t)(rows - 7);
    if (list->selected < list->top)
        list->top = list->selected;
    if (list->selected >= list->top + page)
        list->top = list->selected - page + 1;
    visual_row(3, VIS_TITLE);
    visual_text("        UID  LOGIN             STATE                  ADMIN  DISPLAY NAME", cols);
    for (size_t i = 0; i < page && list->top + i < list->count; ++i) {
        size_t at = list->top + i;
        const struct account *p = &list->items[at];
        struct nm_users_user_info info = {.flags = p->flags};
        char row[176];
        snprintf(row, sizeof row, "%c %9u  %-16.16s  %-21s  %-5s  %s",
                 at == list->selected ? '>' : ' ', (unsigned)p->uid, p->name, users_state(&info),
                 (p->rights & NM_USERS_RIGHT_USERS) ? "yes" : "-", p->display);
        visual_row(4 + (int)i, at == list->selected ? VIS_STATUS : VIS_BODY);
        visual_text(row, cols);
    }
    visual_row(rows - 3, VIS_DIM);
    if (list->status != NM_USERS_OK) {
        visual_text(users_status(list->status), cols);
    } else if (list->count) {
        const struct account *p = &list->items[list->selected];
        char info[108];
        snprintf(info, sizeof info, " %s  |  GID %u  |  Rights 0x%08x", p->name,
                 (unsigned)p->gid, (unsigned)p->rights);
        visual_text(info, cols);
    } else {
        visual_text(" No accounts", cols);
    }
    return page;
}

int main(int argc, char **argv) {
    if (argc != 1) {
        puts("usage: policyedit");
        return argc == 2 && !strcmp(argv[1], "--help") ? 0 : 2;
    }
    struct nm_session session;
    if (users_open(&session) != 0) {
        fputs("policyedit: SRV.Auth unavailable\n", stderr);
        return 1;
    }
    if (!visual_open()) {
        fputs("policyedit: a terminal is required\n", stderr);
        nm_session_close(&session);
        return 1;
    }
    struct accounts list = {0};
    struct nm_users_settings settings = {0};
    read_accounts(&session, &list);
    int64_t policy_status = users_get_settings(&session, &settings);
    bool policy = false;
    const char *message = "";
    for (;;) {
        int rows, cols;
        visual_size(&rows, &cols);
        fputs(VIS_BODY "\033[2J", stdout);
        visual_row(1, VIS_TITLE);
        visual_text(" policyedit  |  Account administration", cols);
        size_t page = 1;
        if (rows >= 12 && cols >= 42) {
            visual_row(2, VIS_DIM);
            visual_text(policy ? "  Accounts    [Policy]" : " [Accounts]    Policy", cols);
            if (policy)
                draw_policy(&settings, policy_status, cols);
            else
                page = draw_accounts(&list, rows, cols);
            visual_row(rows - 2, VIS_DIM);
            visual_text(message, cols);
            visual_row(rows - 1, VIS_BODY);
            visual_text(policy ? " E Edit password policy" : " A Add E Name W Pass L Lock M Admin D Del", cols);
            visual_row(rows, VIS_STATUS);
            visual_text(" Tab Switch view   R Refresh   Q Quit", cols);
        } else {
            visual_row(2, VIS_BODY);
            visual_text("Need 42x12   Q Quit", cols);
        }
        fflush(stdout);
        int key = visual_key(-1);
        if (key == VIS_EOF || key == 3 || key == 'q' || key == 'Q')
            break;
        if (rows < 12 || cols < 42)
            continue;
        if (key >= 'A' && key <= 'Z')
            key += 'a' - 'A';
        if (key == '\t') {
            policy = !policy;
            message = "";
        } else if (key == 'r') {
            read_accounts(&session, &list);
            policy_status = users_get_settings(&session, &settings);
            message = "";
        } else if (policy && key == 'e' && policy_status == NM_USERS_OK) {
            message = edit_policy(&session, &settings);
            policy_status = users_get_settings(&session, &settings);
        } else if (!policy) {
            if (key == VIS_UP && list.selected)
                --list.selected;
            else if (key == VIS_DOWN && list.selected + 1 < list.count)
                ++list.selected;
            else if (key == VIS_PAGE_UP)
                list.selected = list.selected > page ? list.selected - page : 0;
            else if (key == VIS_PAGE_DOWN && list.count)
                list.selected = list.selected + page < list.count ? list.selected + page : list.count - 1;
            else if (key == 'a' || (list.count && key > 0 && key < 128 && strchr("delmw", key))) {
                const struct account *target = list.count ? &list.items[list.selected] : nullptr;
                message = account_action(&session, target, key);
                read_accounts(&session, &list);
            }
        }
    }
    visual_close();
    free(list.items);
    nm_session_close(&session);
    return ferror(stdout) ? 1 : 0;
}
