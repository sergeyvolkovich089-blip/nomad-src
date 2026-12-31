/* libnomad-c: see <nomad/launch.h>. */
#include <nomad/launch.h>

#include <nomad.h>
#include <nomad/proto/fs.h>
#include <nomad/proto/users.h>
#include <string.h>

/* The birth blob srv-exec bakes: argv, an empty string, envp, an empty
 * string, an empty descriptor section. It goes in words of 16 bytes. */
struct blob {
    struct nm_pm *pm;
    unsigned char part[16];
    size_t len, sent;
    int64_t status;
};

static void blob_flush(struct blob *b) {
    if (b->len == 0 || b->status != 0)
        return;
    uint64_t w[2], out[2];
    memset(b->part + b->len, 0, sizeof b->part - b->len);
    memcpy(w, b->part, sizeof w);
    b->status = nm_pm_call(b->pm, NM_PM_OP_ARGV, w[0], w[1], out);
    /* The manager keeps one launch in the making: another program's goes
     * through first. */
    for (int i = 0; b->status == NM_PM_E_ARGS && b->sent == 0 && i < 40; i++) {
        nm_sleep_ms(5);
        b->status = nm_pm_call(b->pm, NM_PM_OP_ARGV, w[0], w[1], out);
    }
    b->sent += b->len;
    b->len = 0;
}

static void blob_put(struct blob *b, const char *text) {
    for (;; text++) {
        b->part[b->len++] = (unsigned char)*text;
        if (b->len == sizeof b->part)
            blob_flush(b);
        if (!*text)
            return;
    }
}

static bool is_file(struct nm_fs *fs, const char *path) {
    uint64_t file;
    if (nm_fs_open(fs, nullptr, path, strlen(path), &file) != NM_FS_OK)
        return false;
    nm_fs_close(fs, file);
    return true;
}

/* The first line of the script `path`: its interpreter, and the argument in
 * `line` or a null pointer. */
static bool script_line(struct nm_fs *fs, const char *path, char line[static 256], char interpreter[static 256],
                        const char **argument) {
    uint64_t file;
    size_t n = 0;
    if (nm_fs_open(fs, nullptr, path, strlen(path), &file) != NM_FS_OK)
        return false;
    const bool read = nm_fs_read_page(fs, file, 0, &n) == NM_FS_OK;
    nm_fs_close(fs, file);
    if (!read || n < 3 || fs->page[0] != '#' || fs->page[1] != '!')
        return false;
    const char *text = (const char *)fs->page + 2;
    const char *end = memchr(text, '\n', n - 2);
    if (!end || (size_t)(end - text) >= 256)
        return false;
    memcpy(line, text, (size_t)(end - text));
    line[end - text] = '\0';
    char *name = line + strspn(line, " \t"), *rest = name + strcspn(name, " \t\r");
    if (*rest)
        *rest++ = '\0';
    rest += strspn(rest, " \t\r");
    for (size_t k = strlen(rest); k && strchr(" \t\r", rest[k - 1]);)
        rest[--k] = '\0';
    *argument = *rest ? rest : nullptr;
    static const char posix[] = "/system/posix/bin/";
    const char *base = strncmp(name, "/bin/", 5) == 0       ? name + 5
                       : strncmp(name, "/usr/bin/", 9) == 0 ? name + 9
                                                            : nullptr;
    if (*name != '/' || strlen(name) + sizeof posix > 256)
        return false;
    interpreter[0] = '\0';
    if (base && !is_file(fs, name)) {
        strcpy(interpreter, posix);
        name = (char *)base;
    }
    strcat(interpreter, name);
    return true;
}

bool nm_script(struct nm_fs *fs, const char *path, struct nm_script *script) {
    const char **first = script->room + NM_SCRIPT_WORDS - 1, *argument;
    *first = script->program = path;
    for (size_t i = 0; i < NM_SCRIPTS_MAX; i++) {
        char *interpreter = script->level[i].interpreter;
        if (!script_line(fs, script->program, script->level[i].line, interpreter, &argument))
            break;
        if (argument)
            *--first = argument;
        *--first = script->program = interpreter;
    }
    script->words = first;
    script->count = (size_t)(script->room + NM_SCRIPT_WORDS - first);
    return script->count > 1;
}

int64_t nm_launch(struct nm_pm *pm, struct nm_fs *fs, uint64_t fs_door, const struct nm_launch_request *what) {
    uint64_t image, sidecar, out[2], sender = what->sender;
    uint64_t seat = what->op == NM_PM_OP_LAUNCH_DESKTOP ? what->seat : NM_VOID_CAP;
    int64_t result = -7; /* PM_E_RESOURCES */
    int64_t session = -1, purse = -1;
    struct nm_script script;
    const char *const *argv = what->argv, *path = what->image;
    const bool scripted = nm_script(fs, path, &script);
    if (scripted)
        path = script.program;
    if (nm_fs_open(fs, nullptr, path, strlen(path), &image) != NM_FS_OK) {
        result = -3; /* PM_E_BAD_HANDLE */
        goto spend;
    }
    /* The manifest is the image's fork; a boot pack has it beside. */
    char beside[256];
    size_t n = strlen(path);
    sidecar = image;
    if (n + sizeof ".mf" <= sizeof beside) {
        memcpy(beside, path, n);
        memcpy(beside + n, ".mf", sizeof ".mf");
        if (nm_fs_open(fs, nullptr, beside, n + 3, &sidecar) != NM_FS_OK)
            sidecar = image;
    }
    const bool own = fs_door == NM_VOID_CAP;
    if (!own) {
        const struct nm_entry *pool = nm_tranche_find(NM_ROLE_POOL, 0, 0);
        session = nomad_cap_mint(fs_door, NOMAD_CAP_REF, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
        if (pool)
            purse = nomad_cap_mint(pool->handle, NOMAD_CAP_REF,
                                   NOMAD_RIGHT_ALLOC | NOMAD_RIGHT_MINT | NOMAD_RIGHT_TRANSFER, 0);
        if (session < 0 || purse < 0)
            goto close;
    }
    struct blob b = {.pm = pm};
    if (scripted) {
        for (size_t i = 0; i < script.count; i++)
            blob_put(&b, script.words[i]);
        argv += *argv != nullptr;
    }
    for (const char *const *a = argv; *a; a++)
        blob_put(&b, *a);
    blob_put(&b, "");
    for (const char *const *e = what->envp; *e; e++)
        blob_put(&b, *e);
    blob_put(&b, "");
    blob_put(&b, "");
    blob_flush(&b);
    if (b.status == 0 && what->withheld != 0)
        b.status = nm_pm_call(pm, NM_PM_OP_NARROW, what->withheld, 0, out);
    if (b.status != 0) {
        result = b.status > 0 ? -b.status : -7;
        (void)nm_pm_call(pm, NM_PM_OP_ARGV_RESET, 0, 0, out);
        goto close;
    }
    /* The caps go without gaps: a launch on the own session has the sender first. */
    const uint64_t caps[4] = {own ? sender : (uint64_t)session, own ? NM_VOID_CAP : (uint64_t)purse,
                              own ? NM_VOID_CAP : sender, seat};
    uint64_t proc = NM_VOID_CAP;
    int64_t status = nm_pm_call_caps(pm, what->op, image, sidecar, caps, out, &proc);
    session = purse = -1; /* conveyed: spent whatever the answer */
    sender = seat = NM_VOID_CAP;
    if (proc != NM_VOID_CAP)
        (void)nomad_cap_destroy(proc);
    result = status == 0 ? (int64_t)out[0] : status > 0 ? -status : -7;
close:
    if (session >= 0)
        (void)nomad_cap_destroy((uint64_t)session);
    if (purse >= 0)
        (void)nomad_cap_destroy((uint64_t)purse);
    if (sidecar != image)
        nm_fs_close(fs, sidecar);
    nm_fs_close(fs, image);
spend:
    if (sender != NM_VOID_CAP)
        (void)nomad_cap_destroy(sender);
    if (seat != NM_VOID_CAP)
        (void)nomad_cap_destroy(seat);
    return result;
}

uint64_t nm_services_held(void) {
    /* The dictionary of include/abi/permabi: under what badge each service comes.
     * Some have one brand for all, some a tag above the program's pid. */
    static const struct {
        uint64_t brand, right;
        uint16_t tag;
    } services[] = {
        {NM_TAG('f', 's', 'e', 's'), NM_USERS_RIGHT_FS, 0},
        {NM_TAG('n', 'e', 't', 'e'), NM_USERS_RIGHT_NET, 'n' | 't' << 8},
        {NM_TAG('t', 'm', 'e', 'p'), NM_USERS_RIGHT_TIMER, 0},
        {0, NM_USERS_RIGHT_AUTH, 'a' | 'u' << 8},
        {0, NM_USERS_RIGHT_MEDIA, 'f' | 'm' << 8},
        {0, NM_USERS_RIGHT_DEVICES, 'd' | 'v' << 8},
        {0, NM_USERS_RIGHT_WAYLAND, 'w' | 'l' << 8},
        {0, NM_USERS_RIGHT_PKG, 'p' | 'k' << 8},
        {0, NM_USERS_RIGHT_PKG, 'p' | 'a' << 8},
        {0, NM_USERS_RIGHT_INSTALL, 'f' | 'i' << 8},
        {0, NM_USERS_RIGHT_NETCONF, 'n' | 'c' << 8},
        {0, NM_USERS_RIGHT_ACCOUNTS, 'a' | 'c' << 8},
        {0, NM_USERS_RIGHT_AUDIO, 's' | 'o' << 8},
    };
    /* A desktop has the door its programs' `wayland` leads to. */
    uint64_t held = nm_tranche_find(NM_ROLE_DOORBELL, NM_TAG('w', 'a', 'y', 'l'), 0) ? NM_USERS_RIGHT_WAYLAND : 0;
    const struct nm_entry *e;
    for (unsigned i = 0; (e = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++)
        for (size_t k = 0; k < sizeof services / sizeof *services; k++)
            if ((services[k].brand && e->badge == services[k].brand) ||
                (services[k].tag && e->badge >> 48 == services[k].tag))
                held |= services[k].right;
    return held;
}
