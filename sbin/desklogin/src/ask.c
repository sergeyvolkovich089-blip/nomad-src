/* desklogin: see ask.h. */
#include "ask.h"

#include <stdio.h>
#include <string.h>

/* As long as a line may be to fit the card (view.c). */
enum { WIDTH = 46 };

static const struct {
    uint32_t bit;
    const char *name;
} rights[] = {
    {NM_USERS_RIGHT_FS, "files"},
    {NM_USERS_RIGHT_NET, "the network"},
    {NM_USERS_RIGHT_TIMER, "timers"},
    {NM_USERS_RIGHT_AUTH, "its own password"},
    {NM_USERS_RIGHT_MEDIA, "whole disks"},
    {NM_USERS_RIGHT_DEVICES, "the list of devices"},
    {NM_USERS_RIGHT_WAYLAND, "the desktop"},
    {NM_USERS_RIGHT_PKG, "the list of programs"},
    {NM_USERS_RIGHT_INSTALL, "installing Nomad"},
};

/* The next line, or null when there is no room. */
static char *line(struct dl_ask *a) { return a->count < DL_ASK_LINES ? a->lines[a->count++] : nullptr; }

static bool say(struct dl_ask *a, const char *text) {
    char *to = line(a);
    if (to)
        snprintf(to, DL_ASK_LINE, "%s", text);
    return to != nullptr;
}

/* A word the program chose, of at most `size` bytes. It is the last on its
 * line, and a part left out is marked. */
static bool say_word(struct dl_ask *a, const char *what, const uint8_t *word, size_t size) {
    char *to = line(a);
    if (!to)
        return false;
    size_t n = 0;
    while (n < size && word[n])
        n++;
    if (n == 0) {
        snprintf(to, DL_ASK_LINE, "%s: none", what);
        return true;
    }
    size_t shown = 0, letters = strlen(what) + 2;
    while (shown < n && letters < WIDTH) {
        shown++;
        while (shown < n && (word[shown] & 0xC0) == 0x80)
            shown++;
        letters++;
    }
    const int len = snprintf(to, DL_ASK_LINE, "%s: ", what);
    if (shown + (size_t)len + 4 > DL_ASK_LINE) {
        shown = DL_ASK_LINE - (size_t)len - 4;
        while (shown > 0 && (word[shown] & 0xC0) == 0x80)
            shown--;
    }
    snprintf(to + len, DL_ASK_LINE - (size_t)len, "%.*s%s", (int)shown, (const char *)word, shown < n ? "\u2026" : "");
    return true;
}

/* "Gets files, the network", over as many lines as it takes. */
static bool say_rights(struct dl_ask *a, const char *what, uint32_t bits) {
    char *to = nullptr;
    size_t len = 0;
    for (size_t i = 0; i < sizeof rights / sizeof *rights; i++) {
        if (!(bits & rights[i].bit))
            continue;
        const size_t more = strlen(rights[i].name) + 2;
        if (!to || len + more > WIDTH) {
            if (to)
                snprintf(to + len, DL_ASK_LINE - len, ",");
            to = line(a);
            if (!to)
                return false;
            len = (size_t)snprintf(to, DL_ASK_LINE, "%s %s", what, rights[i].name);
            what = "   ";
        } else {
            len += (size_t)snprintf(to + len, DL_ASK_LINE - len, ", %s", rights[i].name);
        }
    }
    return true;
}

static bool tell_rights(struct dl_ask *a, uint32_t want, const struct nm_users_user_info *now) {
    /* No service at all stands for the usual ones (RIGHTS_DEFAULT). */
    if (!(want & NM_USERS_RIGHTS_SERVICES))
        want |= NM_USERS_RIGHTS_DEFAULT;
    const uint32_t known = NM_USERS_RIGHTS_SERVICES | NM_USERS_RIGHT_USERS, had = now ? now->rights : 0;
    const uint32_t more = want & ~had, less = had & ~want;
    if ((more | less) & ~known)
        return false;
    bool said = true;
    if (more & NM_USERS_RIGHT_USERS)
        said = say(a, now ? "Becomes an administrator" : "An administrator");
    else if (less & NM_USERS_RIGHT_USERS)
        said = say(a, "Is an administrator no more");
    else if (!now)
        said = say(a, "Not an administrator");
    return said && say_rights(a, now ? "Gets" : "Has", more) && say_rights(a, "Loses", less);
}

static bool tell_flags(struct dl_ask *a, uint32_t want, const struct nm_users_user_info *now) {
    const uint32_t had = now ? now->flags : 0, more = want & ~had, less = had & ~want;
    if ((more | less) & ~(NM_USERS_FLAG_LOCKED | NM_USERS_FLAG_MUST_CHANGE | NM_USERS_FLAG_LOCKED_OUT))
        return false;
    return (!(more & NM_USERS_FLAG_LOCKED) || say(a, "Is locked: nobody can log in")) &&
           (!(less & NM_USERS_FLAG_LOCKED) || say(a, "Is unlocked")) &&
           (!(more & NM_USERS_FLAG_MUST_CHANGE) || say(a, "Chooses a new password at the next login")) &&
           (!(less & NM_USERS_FLAG_MUST_CHANGE) || say(a, "Keeps the password it has")) &&
           (!(less & NM_USERS_FLAG_LOCKED_OUT) || say(a, "May try to log in again at once"));
}

bool dl_ask_tell(struct dl_ask *ask, uint64_t what, const struct nm_users_user_edit *edit,
                 const struct nm_users_user_info *now) {
    const uint64_t kind = what >> 32;
    uint64_t fields = what & UINT32_MAX;
    *ask = (struct dl_ask){0};
    const bool fresh = kind == NM_USERS_PROPOSE_ADD;
    if (fresh == (now != nullptr))
        return false;
    const uint8_t *name = fresh ? edit->name : now->name;
    static const char *const titles[] = {
        [NM_USERS_PROPOSE_ADD] = "Add", [NM_USERS_PROPOSE_UPDATE] = "Change",
        [NM_USERS_PROPOSE_REMOVE] = "Remove", [NM_USERS_PROPOSE_PASSWORD] = "New password for",
    };
    if (kind == 0 || kind >= sizeof titles / sizeof *titles)
        return false;
    snprintf(ask->title, sizeof ask->title, "%s %.31s", titles[kind], (const char *)name);
    switch (kind) {
    case NM_USERS_PROPOSE_REMOVE:
        return say(ask, "The account and its rights are gone for good.") && say(ask, "Its files stay in /home.");
    case NM_USERS_PROPOSE_PASSWORD:
        return true;
    default:
        break;
    }
    if (fresh) {
        fields = NM_USERS_FIELD_DISPLAY | NM_USERS_FIELD_RIGHTS | NM_USERS_FIELD_FLAGS;
        if (edit->uid || edit->gid)
            return false;
    }
    const struct {
        uint64_t bit;
        const char *name;
        const uint8_t *word;
        size_t size;
    } words[] = {
        {NM_USERS_FIELD_DISPLAY, "Full name", edit->display, sizeof edit->display},
        {NM_USERS_FIELD_AVATAR, "Picture", edit->avatar, sizeof edit->avatar},
        {NM_USERS_FIELD_SESSION, "Session", edit->session, sizeof edit->session},
        {NM_USERS_FIELD_LOCALE, "Language", edit->locale, sizeof edit->locale},
        {NM_USERS_FIELD_KEYMAP, "Keyboard", edit->keymap, sizeof edit->keymap},
    };
    uint64_t told = NM_USERS_FIELD_RIGHTS | NM_USERS_FIELD_FLAGS;
    for (size_t i = 0; i < sizeof words / sizeof *words; i++) {
        told |= words[i].bit;
        /* A new account has them only if the program filled them in. */
        const bool named = fields & words[i].bit || (fresh && words[i].word[0]);
        if (named && !say_word(ask, words[i].name, words[i].word, words[i].size))
            return false;
    }
    /* The group is nobody's to change in a window. */
    return !(fields & ~told) && (!(fields & NM_USERS_FIELD_RIGHTS) || tell_rights(ask, edit->rights, now)) &&
           (!(fields & NM_USERS_FIELD_FLAGS) || tell_flags(ask, edit->flags, now)) &&
           (ask->count > 0 || say(ask, "Nothing would change."));
}
