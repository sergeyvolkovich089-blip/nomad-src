/* libnomad-c: see <nomad/launch.h>. */
#include <nomad/launch.h>

#include <nomad.h>
#include <nomad/proto/fs.h>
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

int64_t nm_launch(struct nm_pm *pm, struct nm_fs *fs, uint64_t fs_door, const struct nm_launch_request *what) {
    uint64_t image, sidecar, out[2], sender = what->sender;
    int64_t result = -7; /* PM_E_RESOURCES */
    int64_t session = -1, purse = -1;
    if (nm_fs_open(fs, nullptr, what->image, strlen(what->image), &image) != NM_FS_OK) {
        result = -3; /* PM_E_BAD_HANDLE */
        goto spend;
    }
    /* The manifest is the image's fork; a boot pack has it beside. */
    char beside[256];
    size_t n = strlen(what->image);
    sidecar = image;
    if (n + sizeof ".mf" <= sizeof beside) {
        memcpy(beside, what->image, n);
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
    for (const char *const *a = what->argv; *a; a++)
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
                              own ? NM_VOID_CAP : sender, NM_VOID_CAP};
    uint64_t proc = NM_VOID_CAP;
    int64_t status = nm_pm_call_caps(pm, what->op, image, sidecar, caps, out, &proc);
    session = purse = -1; /* conveyed: spent whatever the answer */
    sender = NM_VOID_CAP;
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
    return result;
}
