#include "user_service.h"
#include "visual.h"

#include <errno.h>
#include <nomad.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* How often the screen looks for account changes and a new size. */
#define REFRESH_MS 500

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
    /* The line's tail, one column free for the cursor. */
    size_t cells = 0;
    unsigned cp;
    for (size_t at = 0; at < len; ++cells)
        at += visual_decode(value + at, len - at, &cp);
    size_t room = cols > 1 ? (size_t)cols - 1 : 0, skip = cells > room ? cells - room : 0;
    if (secret) {
        for (size_t i = skip; i < cells; ++i)
            putchar('*');
    } else {
        for (size_t i = 0; i < skip; ++i) {
            size_t n = visual_decode(value, len, &cp);
            value += n;
            len -= n;
        }
        visual_text(value, cols);
    }
    visual_row(row + 2, VIS_STATUS);
    visual_text(" Enter Accept   Esc Cancel", cols);
    visual_cursor(row + 1, (int)(cells - skip) + 1);
    fflush(stdout);
}

static bool prompt_line(const char *label, char *value, size_t cap, bool secret) {
    size_t len = strlen(value);
    for (;;) {
        int rows, cols;
        visual_size(&rows, &cols);
        if (rows < 3)
            return false;
        prompt_row(rows - 2, cols, label, value, len, secret);
        int key = visual_key(REFRESH_MS);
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

static bool prompt(const char *label, char *value, size_t cap, bool secret) {
    fputs("\033[?25h", stdout);
    bool accepted = prompt_line(label, value, cap, secret);
    fputs("\033[?25l", stdout);
    return accepted;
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

static bool number(const char *value, uint32_t *out) {
    char *end;
    errno = 0;
    unsigned long n = strtoul(value, &end, 10);
    if (!value[0] || strspn(value, "0123456789") != strlen(value) || *end || errno || n > UINT32_MAX)
        return false;
    *out = (uint32_t)n;
    return true;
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
        edit.rights = (uint32_t)NM_USERS_RIGHTS_DEFAULT;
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
    case 'x':
        mask = NM_USERS_FIELD_FLAGS;
        edit.flags = (target->flags & NM_USERS_FLAG_LOCKED) |
                     (~target->flags & (uint32_t)NM_USERS_FLAG_MUST_CHANGE);
        snprintf(label, sizeof label, "%s a new password from %s at the next logon? Type yes to confirm",
                 (edit.flags & NM_USERS_FLAG_MUST_CHANGE) ? "Demand" : "Do not demand", target->name);
        if (!confirm(label))
            goto done;
        break;
    case 's': {
        mask = NM_USERS_FIELD_RIGHTS;
        edit.rights = target->rights;
        char words[96];
        users_rights_text(words, sizeof words, target->rights);
        snprintf(label, sizeof label, "Services for %s: fs net timer auth media devices wayland", target->name);
        if (!prompt(label, words, sizeof words, false))
            goto done;
        if (!users_rights_parse(words, &edit.rights)) {
            message = "Name at least one service (to shut an account out, lock it)";
            goto done;
        }
        break;
    }
    case 'g': {
        mask = NM_USERS_FIELD_GID;
        char value[16];
        snprintf(value, sizeof value, "%u", (unsigned)target->gid);
        snprintf(label, sizeof label, "Group id for %s", target->name);
        if (!prompt(label, value, sizeof value, false))
            goto done;
        if (!number(value, &edit.gid)) {
            message = "Enter a whole number";
            goto done;
        }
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
        if (!number(value, fields[i])) {
            message = "Enter a whole number";
            goto done;
        }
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
        char info[160], services[64];
        users_rights_text(services, sizeof services, p->rights);
        snprintf(info, sizeof info, " %s  |  GID %u  |  %s", p->name, (unsigned)p->gid, services);
        visual_text(info, cols);
    } else {
        visual_text(" No accounts", cols);
    }
    return page;
}

/* These are snapshots. Release the password as soon as the last page arrives. */
static const char *activity(struct nm_session *s, bool journal) {
    char (*lines)[144] = calloc(NM_USERS_LOG_RECORDS, sizeof *lines);
    if (!lines) return "Out of memory";
    size_t count = 0, top = 0;
    uint64_t cursor = 0;
    int64_t status = NM_USERS_OK;
    struct nm_users_user_edit edit = {0};
    if (journal && !proof(edit.actor, edit.actor_password)) {
        users_wipe(&edit, sizeof edit);
        free(lines);
        return "Cancelled";
    }
    do {
        if (journal) {
            struct nm_users_log_record page[USERS_LOG_PAGE];
            size_t size;
            status = users_log_page(s, &cursor, &edit, page, &size);
            for (size_t i = 0; i < size && count < NM_USERS_LOG_RECORDS; ++i) {
                struct nm_users_log_record *r = &page[i];
                char actor[32];
                users_actor_text(actor, sizeof actor, r->actor);
                snprintf(lines[count++], sizeof *lines, "%llu  %.16s  %s  by %s  detail %u",
                         (unsigned long long)r->time, (char *)r->name, users_event(r->kind), actor, r->detail);
            }
        } else {
            struct nm_users_session_info row;
            status = users_session_next(s, &cursor, &row);
            if (status == NM_USERS_E_NO_USER) { status = NM_USERS_OK; break; }
            if (status == NM_USERS_OK) {
                char origin[32];
                users_origin_text(origin, sizeof origin, row.pid);
                snprintf(lines[count++], sizeof *lines, "%llu  %.16s  since %llu  %s",
                         (unsigned long long)row.id, (char *)row.name, (unsigned long long)row.since, origin);
            }
        }
    } while (status == NM_USERS_OK && cursor && count < NM_USERS_LOG_RECORDS);
    users_wipe(&edit, sizeof edit);
    while (status == NM_USERS_OK) {
        int rows, cols;
        visual_size(&rows, &cols);
        fputs(VIS_BODY "\033[2J", stdout);
        visual_row(1, VIS_TITLE);
        visual_text(journal ? "Account log" : "Open sessions", cols);
        size_t height = rows > 3 ? (size_t)(rows - 2) : 1;
        for (size_t i = 0; i < height && top + i < count; ++i) {
            visual_row((int)i + 2, VIS_BODY);
            visual_text(lines[top + i], cols);
        }
        visual_row(rows, VIS_STATUS);
        visual_text("Up/Down Scroll   Q Back", cols);
        fflush(stdout);
        int key = visual_key(REFRESH_MS);
        if (key == 'q' || key == 'Q' || key == VIS_EOF || key == 3 || key == 27) break;
        if (key == VIS_UP && top) --top;
        if (key == VIS_DOWN && top + height < count) ++top;
        if (key == VIS_PAGE_UP) top = top > height ? top - height : 0;
        if (key == VIS_PAGE_DOWN && top + height < count) top += height;
    }
    free(lines);
    return status == NM_USERS_OK ? "" : users_status(status);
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
    int64_t events = users_watch(&session);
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
            visual_text(policy ? " E Edit password policy" : " A Add E Name W Pass X Expire L Lock S Services G Group M Admin D Del", cols);
            visual_row(rows, VIS_STATUS);
            visual_text(" Tab View   O Sessions   J Log   R Refresh   Q Quit", cols);
        } else {
            visual_row(2, VIS_BODY);
            visual_text("Need 42x12   Q Quit", cols);
        }
        fflush(stdout);
        /* Sleep until a key, another client's change or a new size. */
        int key, now_rows, now_cols;
        bool changed = false;
        do {
            key = visual_key(REFRESH_MS);
            changed = events >= 0 && nm_drain((uint64_t)events) > 0;
            visual_size(&now_rows, &now_cols);
        } while (key == VIS_TIMEOUT && !changed && now_rows == rows && now_cols == cols);
        if (changed) {
            read_accounts(&session, &list);
            policy_status = users_get_settings(&session, &settings);
        }
        if (key == VIS_EOF || key == 3 || key == 'q' || key == 'Q')
            break;
        if (rows < 12 || cols < 42)
            continue;
        if (key >= 'A' && key <= 'Z')
            key += 'a' - 'A';
        if (key == '\t') {
            policy = !policy;
            message = "";
        } else if (key == 'o' || key == 'j') {
            message = activity(&session, key == 'j');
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
            else if (key == 'a' || (list.count && key > 0 && key < 128 && strchr("deglmswx", key))) {
                const struct account *target = list.count ? &list.items[list.selected] : nullptr;
                message = account_action(&session, target, key);
                read_accounts(&session, &list);
            }
        }
    }
    visual_close();
    free(list.items);
    if (events >= 0) {
        (void)nomad_ipc_channel_close((uint64_t)events, NOMAD_CAP_OWNED);
        (void)nomad_cap_destroy_owned((uint64_t)events);
    }
    nm_session_close(&session);
    return ferror(stdout) ? 1 : 0;
}
