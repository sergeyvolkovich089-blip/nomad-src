/* The client of srv-pkg: see nomad/pkg.h. */
#include <nomad/pkg.h>

#include <nomad.h>
#include <nomad/fsc.h>
#include <nomad/fsfile.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { PAGE = 4096, HEAD = 4, PAYLOAD = PAGE - HEAD };

static uint64_t door(uint64_t tag) {
    const struct nm_entry *e;
    for (unsigned i = 0; (e = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++)
        if (e->badge >> 48 == tag)
            return e->handle;
    return NM_VOID_CAP;
}

enum nm_pkg_may nm_pkg_may(void) {
    if (door(NM_PKG_ADMIN_TAG) != NM_VOID_CAP)
        return NM_PKG_MAY_CHANGE;
    return door(NM_PKG_APP_TAG) != NM_VOID_CAP ? NM_PKG_MAY_LOOK : NM_PKG_MAY_NOTHING;
}

int nm_pkg_open(struct nm_pkg *p, uint64_t va) {
    memset(p, 0, sizeof *p);
    uint64_t to = door(NM_PKG_ADMIN_TAG);
    if (to == NM_VOID_CAP)
        to = door(NM_PKG_APP_TAG);
    if (to == NM_VOID_CAP || nm_session_open(&p->session, to, va) != 0)
        return -1;
    /* The ring is before it. */
    const uint64_t page = va + NM_PKG_SPAN - PAGE;
    const int64_t frame = nm_frame_alloc(0);
    if (frame >= 0 && nm_map((uint64_t)frame, 1, page, NOMAD_MAP_CACHE_DEFAULT) >= 0) {
        p->frame = (uint64_t)frame;
        p->page = (unsigned char *)(uintptr_t)page;
        return 0;
    }
    if (frame >= 0)
        (void)nomad_cap_destroy_owned((uint64_t)frame);
    nm_session_close(&p->session);
    return -1;
}

void nm_pkg_close(struct nm_pkg *p) {
    if (!p->page)
        return;
    nm_unmap((uint64_t)(uintptr_t)p->page, PAGE);
    (void)nomad_cap_destroy_owned(p->frame);
    nm_session_close(&p->session);
    memset(p, 0, sizeof *p);
}

static int64_t exchange(struct nm_pkg *p, uint64_t op, uint64_t a, uint64_t b, uint64_t cap, uint64_t out[2]) {
    const uint64_t data[4] = {op, ++p->tag, a, b};
    const uint64_t caps[4] = {cap, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    uint64_t reply[4] = {0};
    if (nm_session_call(&p->session, data, caps, nullptr, reply, nullptr) != 0 || reply[0] != data[1])
        return -1;
    if (out) {
        out[0] = reply[2];
        out[1] = reply[3];
    }
    return (int64_t)reply[1];
}

int64_t nm_pkg_call(struct nm_pkg *p, uint64_t op, uint64_t a, uint64_t b, const char *query, uint64_t out[2]) {
    if (!query)
        return exchange(p, op, a, b, NM_VOID_CAP, out);
    const size_t len = strlen(query);
    if (len > PAYLOAD)
        return NM_PKG_E_BAD_FRAME;
    const uint32_t head = (uint32_t)len;
    memcpy(p->page, &head, HEAD);
    memcpy(p->page + HEAD, query, len);
    const int64_t ref = nomad_cap_mint(p->frame, NOMAD_CAP_OWNED,
                                       NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    return ref < 0 ? -1 : exchange(p, op, a, b, (uint64_t)ref, out);
}

int64_t nm_pkg_text(struct nm_pkg *p, uint64_t op, uint64_t a, const char *query, char **text) {
    *text = nullptr;
    size_t have = 0;
    uint64_t at = 0;
    /* A text that changes again and again is not worth waiting for. */
    for (unsigned stale = 0; stale < 100;) {
        uint64_t out[2];
        /* The answer comes in the page, so there is one always. */
        const int64_t status = nm_pkg_call(p, op, a, at, query ? query : "", out);
        if (status == NM_PKG_E_STALE) {
            stale++;
            have = 0;
            at = 0;
            continue;
        }
        const size_t whole = status == NM_PKG_OK ? (size_t)(out[1] & UINT32_MAX) : 0;
        char *more = nullptr;
        if (status == NM_PKG_OK && out[0] <= PAYLOAD && have + out[0] <= whole && (out[0] != 0 || have == whole))
            more = realloc(*text, whole + 1);
        if (!more) {
            free(*text);
            *text = nullptr;
            return status == NM_PKG_OK ? -1 : status;
        }
        *text = more;
        memcpy(more + have, p->page + HEAD, (size_t)out[0]);
        have += (size_t)out[0];
        more[have] = 0;
        if (have == whole)
            return NM_PKG_OK;
        at = (out[1] & ~(uint64_t)UINT32_MAX) | have;
    }
    free(*text);
    *text = nullptr;
    return NM_PKG_E_STALE;
}

int64_t nm_pkg_attach_fs(struct nm_pkg *p) {
    const struct nm_entry *e;
    for (unsigned i = 0; (e = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++)
        if ((uint32_t)e->badge == NM_FS_SERVICE_BRAND)
            return exchange(p, NM_PKG_OP_ATTACH_FS, 0, 0, e->handle, nullptr);
    return NM_PKG_E_NO_FS;
}

int64_t nm_pkg_change(struct nm_pkg *p, const uint64_t *files, size_t file_count, const char *const *names,
                      size_t name_count, uint64_t *job) {
    uint64_t out[2];
    int64_t status = nm_pkg_call(p, NM_PKG_OP_TXN_BEGIN, 0, 0, nullptr, out);
    if (status != NM_PKG_OK)
        return status;
    const uint64_t txn = out[0];
    for (size_t i = 0; i < file_count && status == NM_PKG_OK; i++)
        status = nm_pkg_call(p, NM_PKG_OP_TXN_ADD, txn, files[i], nullptr, nullptr);
    for (size_t i = 0; i < name_count && status == NM_PKG_OK; i++)
        status = nm_pkg_call(p, NM_PKG_OP_TXN_REMOVE, txn, 0, names[i], nullptr);
    if (status == NM_PKG_OK)
        status = nm_pkg_call(p, NM_PKG_OP_TXN_COMMIT, txn, 0, nullptr, out);
    if (status != NM_PKG_OK)
        (void)nm_pkg_call(p, NM_PKG_OP_TXN_ABORT, txn, 0, nullptr, nullptr);
    *job = out[0];
    return status;
}

int64_t nm_pkg_set_source(struct nm_pkg *p, uint64_t file, const char *url, const char *key, uint64_t *job) {
    char query[1024];
    uint64_t out[2] = {0};
    const int n = snprintf(query, sizeof query, "%s\n%s", url, key);
    if (n < 0 || (size_t)n >= sizeof query)
        return NM_PKG_E_BAD_FRAME;
    const int64_t status = nm_pkg_call(p, NM_PKG_OP_SOURCE_SET, file, 0, query, out);
    *job = out[0];
    return status;
}

int64_t nm_pkg_job(struct nm_pkg *p, uint64_t job, struct nm_pkg_job_info *info) {
    const int64_t status = nm_pkg_call(p, NM_PKG_OP_JOB_STATUS, job, 0, "", nullptr);
    return status != NM_PKG_OK || nm_pkg_job_info_decode(info, p->page, NM_PKG_JOB_INFO_LEN) ? status : -1;
}
