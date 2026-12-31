/* desklogin: the login of the graphical system (DISPLAY.md §11).
 *
 * It keeps the screen and seat0 and lends them to the desktop, a program
 * of the user's own session: srv-exec starts it with the user's files and
 * rights, and nothing of the login's. Ctrl+Alt+Delete reaches only this
 * program (srv-input's private lane) and takes both back, whatever the
 * desktop is doing: first the keys, then the screen, and no key counts
 * before both are here. So a password is never typed into a picture some
 * other program has drawn.
 *
 * The desktop is a guest. When it ends, or its session does, the login is
 * back. When this program itself is started again, the screen and the
 * seat are its own already, and the session it had opened is closed. */
#include "account.h" /* liblogon */
#include "clock.h"
#include "form.h"
#include "seats.h"
#include "view.h"

#include <nomad.h>
#include <nomad/fsc.h>
#include <nomad/fsfile.h>
#include <nomad/gfx.h>
#include <nomad/launch.h>
#include <nomad/nm.h>
#include <nomad/proto/display.h>
#include <nomad/proto/fs.h>
#include <nomad/proto/input.h>
#include <nomad/proto/users.h>
#include <nomad/screen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* This program's own windows (below libc's 0x7D00_0000_0000). */
#define SCREEN_RING_VA UINT64_C(0x610000000000)
#define SCREEN_VA UINT64_C(0x611000000000)
#define SEAT_VA UINT64_C(0x620000000000) /* rings of the sessions, 2 pages each */
#define SAS_VA (SEAT_VA + 0x10000)
#define ADMIN_VA (SEAT_VA + 0x20000)
#define AUTH_VA (SEAT_VA + 0x30000)
#define PM_VA (SEAT_VA + 0x40000)
#define POWER_VA (SEAT_VA + 0x50000)
#define KEYS_VA UINT64_C(0x621000000000)
#define SAS_KEYS_VA (KEYS_VA + 0x100000)
#define SCRATCH_VA UINT64_C(0x622000000000)
#define FILES_VA UINT64_C(0x626000000000) /* the user's file session (64 KiB windows) */

#define AUTH_BRAND NM_TAG('a', 's', 'r', 'v')
/* The power role (include/abi/platabi/src/lib.rs). */
#define POWER_BRAND NM_TAG('p', 'w', 'r', 's')
#define POWER_OFF UINT64_C(1)
#define POWER_REBOOT UINT64_C(2)
#define DESKTOP_PATH "/system/giraffa/giraffa-desktop"

/* What the desktop's manifest asks for: the ceiling of its programs. */
#define DESKTOP_SERVICES                                                                                 \
    (NM_USERS_RIGHT_FS | NM_USERS_RIGHT_NET | NM_USERS_RIGHT_DEVICES | NM_USERS_RIGHT_WAYLAND |          \
     NM_USERS_RIGHT_PKG | NM_USERS_RIGHT_INSTALL)
/* Without these there is no desktop at all. */
#define DESKTOP_NEEDS (NM_USERS_RIGHT_FS | NM_USERS_RIGHT_WAYLAND)

enum : uint64_t { WAKE_KEYS = 1, WAKE_SAS = 2, WAKE_SCREEN = 4, WAKE_ACCOUNT = 8 };
/* Nothing is polled; a lost wake costs at most this long. */
enum { LOOK_MS = 1000, LOOK_BEHIND_MS = 5000 };
/* The accounts are on a volume that may still be on its way. */
enum { LOOK_START_MS = 100, START_MS = 15000 };

enum place {
    AT_START, /* until the accounts are known */
    AT_SETUP, /* there are none: the owner makes theirs */
    AT_LOGIN,
    AT_DESKTOP, /* the screen and the seat are lent */
    AT_MENU,
    AT_LOCK,
    AT_PASSWORD,
    AT_CONFIRM, /* a program's change of the accounts */
};

static struct {
    /* The doors srv-init gave. */
    uint64_t admin, own_seat, desk_seat, desk_screen;

    struct nm_waiter waiter;
    struct nm_screen screen;
    struct lw_seats seats;
    struct nm_session auth;
    struct lw_account account;
    struct nm_pm pm;

    enum place at;
    struct lw_login form;
    enum dl_choice chosen;
    const char *line; /* a word above the menu, or what is going on */
    struct lw_clock clock;
    bool screen_changed; /* its size or its server: ask and draw again */
    struct gfx_rect card; /* where the panel was drawn last */

    /* The open session: the user's name, the desktop's pid (0: none). */
    char user[LW_LOGIN_MAX + 1];
    uint64_t desktop;
    bool death_watched;

    /* Who may log in here is not known yet; AT_START gives up then. */
    bool unsettled;
    uint64_t start_ends;

    /* The change on the screen (AT_CONFIRM). */
    struct {
        uint64_t id, what; /* PROPOSAL_NEXT's words */
        struct nm_users_user_edit edit;
        struct dl_ask told;
    } proposal;
} me;

static void say(const char *what) {
    char line[96];
    snprintf(line, sizeof line, "desklogin: %s", what);
    nm_log(line);
}

[[noreturn]] static void die(const char *why) {
    say(why);
    exit(1);
}

static uint64_t door(uint64_t badge) {
    const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, badge, 0);
    if (!e)
        die("a door is missing (is this the role `login`?)");
    return e->handle;
}

/* --- The picture ---------------------------------------------------------- */

static void draw(enum dl_part part, bool waiting) {
    static const enum dl_page pages[] = {
        [AT_START] = DL_WAIT, [AT_SETUP] = DL_SETUP, [AT_LOGIN] = DL_LOGIN, [AT_DESKTOP] = DL_WAIT, [AT_MENU] = DL_MENU,
        [AT_LOCK] = DL_LOCKED, [AT_PASSWORD] = DL_PASSWORD, [AT_CONFIRM] = DL_CONFIRM,
    };
    for (int attempt = 0; attempt < 4; attempt++) {
        if (me.screen_changed || !me.screen.pixels) {
            /* No monitor, or a server that starts again: the next event or
             * look finds it. */
            if (nm_screen_look(&me.screen) != 0) {
                me.screen_changed = true;
                return;
            }
            me.screen_changed = false;
            part = DL_ALL;
        }
        struct gfx_surface s = {me.screen.pixels, me.screen.pitch, (int)me.screen.width, (int)me.screen.height,
                                (uint8_t)me.screen.format};
        const struct dl_view view = {
            .page = waiting ? DL_WAIT : pages[me.at], .form = &me.form, .user = me.user, .line = me.line,
            .chosen = me.chosen, .ask = &me.proposal.told, .clock = me.clock,
        };
        const struct gfx_rect card = dl_card(&s, &view);
        if (part == DL_CARD && memcmp(&card, &me.card, sizeof card) != 0)
            part = DL_ALL;
        me.card = card;
        const struct gfx_rect r = dl_draw(&s, &view, part);
        if (r.w <= 0 || r.h <= 0)
            return;
        const uint64_t status = nm_screen_show(&me.screen, r.x, r.y, r.w, r.h);
        if (status == NM_DISPLAY_OK || status == NM_DISPLAY_E_NOT_HOLDER)
            return;
        if (status == NM_DISPLAY_E_BUSY)
            nm_sleep_ms(5);
        else
            me.screen_changed = true;
    }
}

/* One line in place of the form while something takes its time. */
static void draw_wait(const char *line) {
    me.line = line;
    draw(DL_CARD, true);
    me.line = nullptr;
}

static bool tell_time(void) {
    struct lw_clock now;
    lw_clock_at(&now, nomad_time_realtime() / 1000000000);
    const bool changed = now.min != me.clock.min || now.hour != me.clock.hour || now.day != me.clock.day;
    me.clock = now;
    return changed;
}

/* --- Whose screen and seat ------------------------------------------------ */

/* The seat goes to the holder of `door`'s badge. */
static bool assign_seat(uint64_t door) {
    const int64_t copy = nomad_cap_mint(door, NOMAD_CAP_REF, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    return copy >= 0 && nm_seat_assign(me.admin, (uint64_t)copy, ADMIN_VA) == 0;
}

/* A server may be starting again just now. */
static bool insist(bool (*step)(void)) {
    for (int i = 0; i < 20; i++) {
        if (step())
            return true;
        nm_sleep_ms(100);
    }
    return false;
}

static bool take_seat(void) {
    nm_seat_close(&me.seats.owner);
    if (!assign_seat(me.own_seat) || nm_seat_subscribe(&me.seats.owner, me.own_seat, SEAT_VA, KEYS_VA) != 0)
        return false;
    if (nm_seat_wake(&me.seats.owner, &me.waiter, WAKE_KEYS) != 0)
        say("no wake lane for the keys");
    return true;
}

/* Ctrl+Alt+Delete is this program's for good, whoever has the seat. */
static bool take_attention(void) {
    nm_seat_close(&me.seats.sas);
    return nm_seat_subscribe(&me.seats.sas, door(NM_INPUT_ROLE_SAS), SAS_VA, SAS_KEYS_VA) == 0 &&
           nm_seat_wake(&me.seats.sas, &me.waiter, WAKE_SAS) == 0;
}

static bool take_screen(void) { return nm_screen_give(&me.screen, 0) == NM_DISPLAY_OK; }

/* From here on the keys and the screen are this program's; `place` is
 * drawn before the first key counts. */
static bool take_over(enum place place) {
    if (!insist(take_seat) || !insist(take_screen)) {
        say("the screen was not taken back");
        return false;
    }
    /* The seat comes with a list of what is held; the private lane of
     * Ctrl+Alt+Delete was here all along. */
    lw_keys_init(&me.seats.keys);
    me.at = place;
    (void)tell_time();
    draw(DL_ALL, false);
    return true;
}

static bool lend_seat(void) { return assign_seat(me.desk_seat); }
static bool lend_screen(void) { return nm_screen_give(&me.screen, NM_DISPLAY_MASTER_DESKTOP) == NM_DISPLAY_OK; }

/* The other way round. The seat goes first here too: the desktop opens it
 * when it hears that the screen is its own. */
static bool hand_over(void) {
    nm_seat_close(&me.seats.owner);
    if (!insist(lend_seat) || !insist(lend_screen))
        return false;
    me.at = AT_DESKTOP;
    return true;
}

/* --- The session ----------------------------------------------------------- */

static void show_login(const char *why) {
    char name[LW_NAME_MAX + 1];
    lw_login_init(&me.form);
    if (!me.unsettled && lw_accounts_look(&me.auth, SCRATCH_VA, name) == LW_ACCOUNTS_OPEN) {
        lw_login_for(&me.form, name);
        why = why ? why : "There is no password: press Enter.";
    }
    if (why)
        snprintf(me.form.msg, sizeof me.form.msg, "%s", why);
    me.line = nullptr;
    me.at = AT_LOGIN;
    draw(DL_ALL, false);
}

/* Whether the desktop is gone. The first look leaves a wake with
 * srv-exec, for its death. */
static bool desktop_gone(void) {
    if (!me.desktop)
        return true;
    uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP}, out[2] = {0};
    uint64_t flags = NM_PM_WAIT_NOHANG;
    if (!me.death_watched) {
        const int64_t wake = nomad_cap_mint(me.waiter.sync, NOMAD_CAP_OWNED,
                                            NOMAD_RIGHT_SIGNAL | NOMAD_RIGHT_TRANSFER, 0);
        if (wake >= 0) {
            caps[0] = (uint64_t)wake;
            flags = NM_PM_WAIT_PARK;
            me.death_watched = true;
        }
    }
    /* Unknown to srv-exec: a new one, whose predecessor's programs are
     * gone. No answer: ask again. */
    const int64_t status = nm_pm_call_caps(&me.pm, NM_PM_OP_WAIT, me.desktop, flags, caps, out, nullptr);
    if (status < 0)
        me.death_watched = false;
    return status > 0 || (status == 0 && out[0] != 0);
}

/* Closes the session and everything it runs. The screen and the seat are
 * here already. */
static void close_session(void) {
    /* srv-exec stops the programs of a session srv-auth has closed. */
    (void)lw_auth_call(&me.auth, NM_AUTH_OP_LOGOFF, me.account.session, NM_VOID_CAP, nullptr);
    me.account.session = 0;
    for (int i = 0; !desktop_gone() && i < 100; i++) {
        uint64_t out[2];
        if (i % 20 == 10)
            (void)nm_pm_call(&me.pm, NM_PM_OP_KILL, me.desktop, 0, out);
        nm_sleep_ms(50);
    }
    me.desktop = 0;
    me.death_watched = false;
    memset(me.user, 0, sizeof me.user);
    say("logged off");
}

static void end_session(const char *why) {
    draw_wait("Logging off\u2026");
    close_session();
    show_login(why);
}

/* The session ends first, so that its programs write nothing more; the
 * power role puts the volumes on their media. Answers only when the machine
 * stays on. */
static void leave(uint64_t op) {
    draw_wait(op == POWER_REBOOT ? "Restarting\u2026" : "Turning off\u2026");
    close_session();
    const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, POWER_BRAND, 0);
    struct nm_session power;
    if (e && nm_session_open(&power, e->handle, POWER_VA) == 0) {
        const uint64_t data[4] = {op, 1, 0, 0};
        uint64_t reply[4];
        (void)nm_session_call(&power, data, nullptr, nullptr, reply, nullptr);
        nm_session_close(&power);
    }
    say("the machine stays on");
    show_login("The computer did not do it. Its power button may.");
}

/* The sessions an earlier instance of this program left behind. */
static void end_stale_sessions(void) {
    for (uint64_t after = 0, guard = 0; guard < 256; guard++) {
        struct nm_users_session_info info;
        uint8_t frame[NM_USERS_SESSION_INFO_LEN] = {0};
        uint64_t next[2] = {0};
        if (nm_users_call(&me.auth, NM_USERS_OP_SESSION_LIST, after, 0, frame, sizeof frame, SCRATCH_VA, next) !=
                NM_USERS_OK ||
            !nm_users_session_info_decode(&info, frame, sizeof frame))
            return;
        /* srv-auth lets a client close its own only. */
        if (info.pid == 0 && lw_auth_call(&me.auth, NM_AUTH_OP_LOGOFF, info.id, NM_VOID_CAP, nullptr) == 0)
            say("closed a session of before");
        after = next[0];
        if (after == 0)
            return;
    }
}

static bool is_dir(struct nm_fs *files, const char *path) {
    uint64_t h;
    unsigned kind = 0;
    if (nm_fs_open(files, nullptr, path, strlen(path), &h) != NM_FS_OK)
        return false;
    const bool dir = nm_fs_kind(files, h, &kind) == NM_FS_OK && kind == NM_FS_KIND_DIR;
    nm_fs_close(files, h);
    return dir;
}

static int64_t launch_desktop(struct nm_fs *files, uint64_t files_door, uint64_t rights) {
    const int64_t screen = nomad_cap_mint(me.desk_screen, NOMAD_CAP_REF, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    const int64_t seat = nomad_cap_mint(me.desk_seat, NOMAD_CAP_REF, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    char user[LW_LOGIN_MAX + 8], home[LW_LOGIN_MAX + 16], dir[LW_LOGIN_MAX + 8];
    snprintf(user, sizeof user, "USER=%s", me.user);
    snprintf(dir, sizeof dir, "/home/%s", me.user);
    snprintf(home, sizeof home, "HOME=%s", is_dir(files, dir) ? dir : "/tmp");
    const char *const env[] = {user, home, "PWD=/", nullptr};
    const char *const argv[] = {DESKTOP_PATH, nullptr};
    const struct nm_launch_request desktop = {
        .image = DESKTOP_PATH, .argv = argv, .envp = env, .op = NM_PM_OP_LAUNCH_DESKTOP,
        .sender = screen < 0 ? NM_VOID_CAP : (uint64_t)screen,
        .withheld = DESKTOP_SERVICES & ~rights, /* never wider than the account */
        .seat = seat < 0 ? NM_VOID_CAP : (uint64_t)seat,
    };
    return nm_launch(&me.pm, files, files_door, &desktop);
}

/* The session is open: its desktop, with the screen and the seat. */
static void start_desktop(uint64_t files_door) {
    static struct nm_fs files;
    files = (struct nm_fs){0};
    const uint64_t rights = lw_account_rights(&me.account);
    if ((rights & DESKTOP_NEEDS) != DESKTOP_NEEDS)
        return end_session("This account has no right to use the desktop.");
    if (files_door == NM_VOID_CAP || nm_fs_connect_door(&files, files_door, FILES_VA) != 0)
        return end_session("The files of this account are not ready, try again.");
    draw_wait("Starting the desktop\u2026");
    /* The desktop finds both its own when it starts; this picture stays
     * until its first. */
    int64_t pid = -1;
    const bool lent = hand_over();
    if (lent)
        pid = launch_desktop(&files, files_door, rights);
    nm_fs_disconnect(&files);
    if (pid > 0) {
        me.desktop = (uint64_t)pid;
        me.death_watched = false;
        say("the desktop runs");
        return;
    }
    char why[LW_MSG_MAX];
    snprintf(why, sizeof why, lent ? "The desktop did not start (error %d)." : "The screen is not ready, try again.",
             (int)-pid);
    say(why);
    (void)take_over(AT_LOGIN);
    end_session(why);
}

/* --- The forms --------------------------------------------------------------- */

/* The new password of the form. True: the account has it. */
static bool change_password(void) {
    const int64_t status = lw_change_password(&me.auth, &me.form, SCRATCH_VA);
    if (status == NM_USERS_OK) {
        say("password changed");
        return true;
    }
    if (status == NM_USERS_E_WEAK_PASSWORD)
        lw_login_ask_new(&me.form, "The new password is too short.");
    else if (status == NM_USERS_E_SAME_PASSWORD)
        lw_login_ask_new(&me.form, "That is the old password, choose another.");
    else
        lw_login_again(&me.form, "The password was not changed.");
    return false;
}

/* The password that was just set is the one to log on with. */
static void use_fresh(struct lw_login *form) {
    memset_explicit(form->pass, 0, sizeof form->pass);
    memcpy(form->pass, form->fresh, form->fresh_len);
    form->pass_len = form->fresh_len;
}

static void log_on(bool change) {
    struct lw_login *form = &me.form;
    if (change) {
        if (!change_password())
            return;
        use_fresh(form);
    }
    uint64_t session = 0, files_door = NM_VOID_CAP;
    const int64_t status = nm_auth_logon_fs(&me.auth, form->login, form->pass, form->pass_len, SCRATCH_VA, &session,
                                            &files_door);
    if (status == NM_AUTH_E_MUST_CHANGE && !change)
        return lw_login_ask_new(form, "The password has expired, choose a new one.");
    say(status == 0 ? "logon ok" : "logon refused");
    if (status != 0) {
        lw_login_again(form, status < 0 ? "The login service does not answer." : "The name or the password is wrong.");
        return;
    }
    memcpy(me.user, form->login, form->login_len);
    me.user[form->login_len] = 0;
    lw_login_wipe(form);
    lw_account_begin(&me.account, session);
    start_desktop(files_door);
    if (files_door != NM_VOID_CAP)
        (void)nomad_cap_destroy(files_door);
}

/* The filled form of AT_SETUP: the owner's account, then their desktop. */
static void make_owner(void) {
    struct lw_login *form = &me.form;
    const int64_t status = lw_make_owner(&me.auth, form, SCRATCH_VA);
    if (status == NM_USERS_E_WEAK_PASSWORD)
        return lw_login_ask_new(form, "The password is too short.");
    if (status != NM_USERS_OK) {
        say("the owner's account was not made");
        return lw_login_ask_new(form, "The account was not saved, try again.");
    }
    say("the owner's account is there");
    form->first = false;
    me.at = AT_LOGIN;
    use_fresh(form);
    log_on(false);
}

/* What this program begins with: the login, the owner's account where there
 * is none yet, or nothing at all where the only account has no password (a
 * system in memory). Only once: whoever logs off sees the login. */
static void look_at_accounts(void) {
    if (!me.unsettled || me.at == AT_DESKTOP)
        return;
    char name[LW_NAME_MAX + 1];
    const enum lw_accounts there = lw_accounts_look(&me.auth, SCRATCH_VA, name);
    if (there == LW_ACCOUNTS_UNKNOWN) {
        if (me.at == AT_START && (uint64_t)nomad_time_now() >= me.start_ends) {
            say("the accounts are not there");
            show_login("The disk with the accounts does not answer.");
        }
        return;
    }
    me.unsettled = false;
    if (there == LW_ACCOUNTS_NONE) {
        say("no accounts yet");
        lw_login_first(&me.form);
        me.line = nullptr;
        me.at = AT_SETUP;
        return draw(DL_ALL, false);
    }
    if (me.at == AT_START || there == LW_ACCOUNTS_OPEN)
        show_login(nullptr);
    if (there == LW_ACCOUNTS_OPEN) {
        log_on(false);
        if (me.at != AT_DESKTOP)
            draw(DL_ALL, false);
    }
}

static void resume(void) {
    lw_login_wipe(&me.form);
    me.line = nullptr;
    if (!hand_over()) {
        say("the desktop did not get the screen");
        if (take_over(AT_MENU))
            draw(DL_ALL, false);
    }
}

static void lock(void) {
    lw_login_for(&me.form, me.user);
    me.line = nullptr;
    me.at = AT_LOCK;
}

static void choose(enum dl_choice choice) {
    switch (choice) {
    case DL_RETURN:
        return resume();
    case DL_LOCK:
        lock();
        break;
    case DL_CHANGE:
        lw_login_for(&me.form, me.user);
        me.at = AT_PASSWORD;
        break;
    case DL_RESTART:
        return leave(POWER_REBOOT);
    case DL_OFF:
        return leave(POWER_OFF);
    default:
        return end_session(nullptr);
    }
    draw(DL_CARD, false);
}

/* --- What a program asks to change (PROPOSE) ----------------------------------- */

static bool find_user(uint64_t uid, struct nm_users_user_info *info) {
    uint64_t next[2] = {0};
    for (unsigned guard = 0; guard < 4096; guard++) {
        uint8_t frame[NM_USERS_USER_INFO_LEN] = {0};
        if (nm_users_call(&me.auth, NM_USERS_OP_USER_LIST, next[0], 0, frame, sizeof frame, SCRATCH_VA, next) !=
                NM_USERS_OK ||
            !nm_users_user_info_decode(info, frame, sizeof frame))
            return false;
        if (info->uid == uid)
            return true;
        if (next[0] == 0)
            return false;
    }
    return false;
}

static void close_proposal(uint64_t outcome) {
    (void)nm_users_call(&me.auth, NM_USERS_OP_PROPOSAL_CLOSE, me.proposal.id, outcome, nullptr, 0, SCRATCH_VA, nullptr);
    memset(&me.proposal, 0, sizeof me.proposal);
}

/* Whether there is a change to confirm; it is ready to be shown. */
static bool take_proposal(void) {
    uint8_t frame[NM_USERS_USER_EDIT_LEN] = {0};
    uint64_t words[2] = {0};
    struct nm_users_user_info now;
    if (nm_users_call(&me.auth, NM_USERS_OP_PROPOSAL_NEXT, 0, 0, frame, sizeof frame, SCRATCH_VA, words) != NM_USERS_OK)
        return false;
    me.proposal.id = words[0];
    me.proposal.what = words[1];
    const bool fresh = words[1] >> 32 == NM_USERS_PROPOSE_ADD;
    if (!nm_users_user_edit_decode(&me.proposal.edit, frame, sizeof frame) ||
        (!fresh && !find_user(me.proposal.edit.uid, &now))) {
        close_proposal(NM_USERS_E_NO_USER);
        return false;
    }
    if (!dl_ask_tell(&me.proposal.told, words[1], &me.proposal.edit, fresh ? nullptr : &now)) {
        close_proposal(NM_USERS_E_BAD_FIELD);
        return false;
    }
    return true;
}

/* Makes the change with the passwords of the form. */
static void make_change(void) {
    static const uint64_t ops[] = {
        [NM_USERS_PROPOSE_ADD] = NM_USERS_OP_USER_ADD, [NM_USERS_PROPOSE_UPDATE] = NM_USERS_OP_USER_UPDATE,
        [NM_USERS_PROPOSE_REMOVE] = NM_USERS_OP_USER_REMOVE, [NM_USERS_PROPOSE_PASSWORD] = NM_USERS_OP_USER_PASSWORD,
    };
    const struct lw_login *form = &me.form;
    struct nm_users_user_edit edit = me.proposal.edit;
    uint8_t frame[NM_USERS_USER_EDIT_LEN];
    int64_t status = NM_USERS_E_BAD_FIELD;
    if (form->login_len < sizeof edit.actor && form->pass_len < sizeof edit.actor_password &&
        form->fresh_len < sizeof edit.password) {
        memcpy(edit.actor, form->login, form->login_len);
        memcpy(edit.actor_password, form->pass, form->pass_len);
        memcpy(edit.password, form->fresh, form->fresh_len);
        nm_users_user_edit_encode(&edit, frame, sizeof frame);
        /* USER_ADD reads no words, and the others not all of them. */
        status = nm_users_call(&me.auth, ops[me.proposal.what >> 32], edit.uid, me.proposal.what & UINT32_MAX, frame,
                               sizeof frame, SCRATCH_VA, nullptr);
    }
    memset_explicit(&edit, 0, sizeof edit);
    memset_explicit(frame, 0, sizeof frame);
    if (status == NM_USERS_E_WEAK_PASSWORD)
        return lw_login_ask_new(&me.form, "The new password is too short.");
    if (status == NM_USERS_E_SAME_PASSWORD)
        return lw_login_ask_new(&me.form, "That is the old password, choose another.");
    say(status == NM_USERS_OK ? "the accounts were changed" : "the change of the accounts was refused");
    close_proposal(status < 0 ? NM_USERS_E_IO : (uint64_t)status);
    resume();
}

static void confirm(enum lw_action action) {
    if (action == LW_CANCEL) {
        close_proposal(NM_USERS_E_CANCELLED);
        return resume();
    }
    if (action == LW_SUBMIT) {
        /* The password stays in the form for the change itself. */
        struct lw_login copy = me.form;
        if (!lw_prove(&me.auth, &copy, SCRATCH_VA))
            return lw_login_again(&me.form, "The password is wrong.");
        const uint64_t kind = me.proposal.what >> 32;
        if (kind == NM_USERS_PROPOSE_ADD || kind == NM_USERS_PROPOSE_PASSWORD)
            return lw_login_ask_new(&me.form, "");
    }
    make_change();
}

static void show_menu(const char *line) {
    me.at = AT_MENU;
    me.chosen = DL_RETURN;
    me.line = line;
    draw(DL_CARD, false);
}

static void menu_key(uint32_t usage, enum lw_keycode code) {
    enum { TAB = 0x7002B, DOWN = 0x70051, UP = 0x70052 };
    if (code == LW_K_ENTER)
        return choose(me.chosen);
    if (code == LW_K_ESCAPE)
        return resume();
    if (usage == DOWN || usage == TAB)
        me.chosen = (enum dl_choice)((me.chosen + 1) % DL_CHOICES);
    else if (usage == UP)
        me.chosen = (enum dl_choice)((me.chosen + DL_CHOICES - 1) % DL_CHOICES);
    else
        return;
    draw(DL_CARD, false);
}

static void form_key(enum lw_keycode code, uint32_t cp) {
    struct lw_login *form = &me.form;
    enum lw_key key;
    if (me.at == AT_START || !lw_form_key(code, &key))
        return;
    const enum lw_action action = lw_login_key(form, key, cp);
    if (action == LW_CANCEL && me.at == AT_PASSWORD)
        return show_menu(nullptr);
    if (action == LW_CANCEL && me.at == AT_CONFIRM)
        return confirm(action);
    draw(DL_CARD, false); /* "one moment" too: what follows takes time */
    if (action != LW_SUBMIT && action != LW_CHANGE)
        return;
    switch (me.at) {
    case AT_LOGIN:
        log_on(action == LW_CHANGE);
        break;
    case AT_SETUP:
        make_owner();
        break;
    case AT_LOCK:
        if (lw_prove(&me.auth, form, SCRATCH_VA))
            return resume();
        lw_login_again(form, "The password is wrong.");
        break;
    case AT_PASSWORD:
        if (action == LW_SUBMIT) {
            /* The old password stays in the form for the change itself. */
            struct lw_login copy = *form;
            const bool right = lw_prove(&me.auth, &copy, SCRATCH_VA);
            if (right)
                lw_login_ask_new(form, "");
            else
                lw_login_again(form, "The password is wrong.");
        } else if (change_password()) {
            lw_login_wipe(form);
            return show_menu("The password was changed.");
        }
        break;
    case AT_CONFIRM:
        confirm(action);
        break;
    default:
        return;
    }
    if (me.at != AT_DESKTOP)
        draw(DL_CARD, false);
}

/* --- Events -------------------------------------------------------------------- */

static void attention(void) {
    if (me.at != AT_DESKTOP)
        return; /* the login is on the screen already */
    me.chosen = DL_RETURN;
    me.line = nullptr;
    /* A program asks to change the accounts: only here is it confirmed, for
     * no program can draw this screen. */
    const bool asked = take_proposal();
    if (asked)
        lw_login_for(&me.form, me.user);
    if (!take_over(asked ? AT_CONFIRM : AT_MENU) && asked)
        close_proposal(NM_USERS_E_CANCELLED);
}

static size_t hear_keys(void) {
    struct lw_key_event events[2 * LW_KEY_BATCH];
    const size_t n = lw_seats_poll(&me.seats, events);
    bool elsewhere = false; /* the picture is another one than the batch began with */
    for (size_t i = 0; i < n; i++) {
        const struct nm_input_event *e = &events[i].raw;
        const enum place was = me.at;
        if (e->flags & NM_INPUT_FLAG_SYNC_LOST)
            lw_seats_release(&me.seats);
        /* Of the three keys every release counts, whatever is on the screen:
         * one that is missed leaves its key down for good, and Ctrl alone
         * would bring the menu up. */
        if (events[i].reserved) {
            if (lw_seats_attention(&me.seats, e))
                attention();
        } else if (me.at != AT_DESKTOP && !elsewhere) {
            uint32_t cp = 0;
            const enum lw_keycode code = lw_keys_feed(&me.seats.keys, e->usage, e->value, &cp);
            /* A key that was down before the seat came here was pressed
             * for somebody else. */
            if (e->value != 1 || (e->flags & NM_INPUT_FLAG_ENTER))
                continue;
            if (me.at == AT_MENU)
                menu_key(e->usage, code);
            else
                form_key(code, cp);
        }
        /* The rest of the batch was typed into another picture. */
        elsewhere |= (was == AT_DESKTOP) != (me.at == AT_DESKTOP);
    }
    memset_explicit(events, 0, sizeof events);
    return n;
}

/* srv-input was started again: the keys are nobody's until they are given
 * out anew. Asked for every few seconds. */
static void look_after_seat(void) {
    static uint64_t next;
    if ((uint64_t)nomad_time_now() < next)
        return;
    next = nm_deadline_ms(LOOK_BEHIND_MS);
    if (nm_seat_alive(&me.seats.sas))
        return;
    say("the keyboard server was started again");
    if (!insist(take_attention))
        return; /* the next look tries again */
    memset(&me.seats.attention, 0, sizeof me.seats.attention);
    lw_keys_release(&me.seats.keys);
    if (me.at != AT_DESKTOP) {
        if (!insist(take_seat))
            nm_seat_close(&me.seats.sas); /* reads as not alive: the next look starts over */
        return;
    }
    /* The desktop opens the seat when the screen comes to it. */
    if (!insist(take_screen) || !hand_over())
        (void)take_over(AT_MENU);
}

static void hear_screen(void) {
    const uint64_t events = nm_screen_events(&me.screen);
    if (events == 0 && !me.screen_changed)
        return;
    me.screen_changed |= (events & (NM_DISPLAY_EVENT_HOTPLUG | NM_DISPLAY_EVENT_DEVICE_LOST)) != 0;
    if (me.at != AT_DESKTOP) {
        if (me.screen_changed)
            draw(DL_ALL, false);
        return;
    }
    /* The desktop gave the screen back by itself: the user locks it. Or it
     * has just died, which the next look at it tells. */
    const bool looked = nm_screen_look(&me.screen) >= 0;
    me.screen_changed |= !looked;
    if (looked && (me.screen.features & NM_DISPLAY_FEATURE_SCREEN)) {
        lock();
        (void)take_over(AT_LOCK);
    }
}

static void hear_session(void) {
    if (!me.account.session)
        return;
    const char *why = nullptr;
    if (desktop_gone())
        why = "The desktop has ended.";
    else if (lw_account_ended(&me.account))
        why = "The session was closed from outside.";
    if (!why)
        return;
    say(why);
    if (me.at != AT_DESKTOP || take_over(AT_LOGIN))
        end_session(why);
}

int main(void) {
    me.admin = door(NM_INPUT_ROLE_SEAT_ADMIN);
    me.own_seat = door(NM_INPUT_ROLE_OWNER);
    me.desk_seat = door(NM_INPUT_ROLE_OWNER | NM_INPUT_OWNER_DESKTOP << 32);
    me.desk_screen = door(NM_DISPLAY_MASTER_BRAND | NM_DISPLAY_MASTER_DESKTOP << 32);
    if (nm_waiter_init(&me.waiter) != 0)
        die("no sleep handle");
    if (nm_screen_open(&me.screen, door(NM_DISPLAY_MASTER_BRAND), SCREEN_RING_VA, SCREEN_VA, &me.waiter,
                       WAKE_SCREEN) != 0)
        die("no screen");
    if (!insist(take_attention))
        die("no Ctrl+Alt+Delete");
    if (nm_session_open(&me.auth, door(AUTH_BRAND), AUTH_VA) != 0 || nm_pm_open(&me.pm, PM_VA) != 0)
        die("no login service");
    lw_login_init(&me.form);
    me.unsettled = true;
    me.start_ends = nm_deadline_ms(START_MS);
    me.line = "Starting\u2026";
    if (!take_over(AT_START))
        die("no keyboard");
    say("ready");
    lw_account_watch(&me.account, &me.auth, &me.waiter, WAKE_ACCOUNT);
    end_stale_sessions();
    for (;;) {
        const size_t heard = hear_keys();
        hear_screen();
        hear_session();
        look_at_accounts();
        look_after_seat();
        const bool behind = me.at == AT_DESKTOP;
        if (tell_time() && !behind)
            draw(DL_TIME, false);
        if (heard == 0)
            (void)nm_waiter_wait(&me.waiter, nm_deadline_ms(behind         ? LOOK_BEHIND_MS
                                                            : me.at == AT_START ? LOOK_START_MS
                                                                                : LOOK_MS));
    }
}
