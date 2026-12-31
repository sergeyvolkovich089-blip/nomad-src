/* nomad/pkg.h: the packages under /apps and the repositories they come from
 * (srv-pkg, the service "pkg"). include/proto/pkg.nidl says what the answers look like
 * and who may do what. Target only. */
#ifndef NOMAD_PKG_H
#define NOMAD_PKG_H

#include <nomad/nm.h>
#include <nomad/proto/pkg.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The address space it takes, page-aligned. */
#define NM_PKG_SPAN (4 * UINT64_C(4096))

struct nm_pkg {
    struct nm_session session;
    uint64_t frame, tag;
    unsigned char *page;
};

/* What the program may do there. */
enum nm_pkg_may { NM_PKG_MAY_NOTHING, NM_PKG_MAY_LOOK, NM_PKG_MAY_CHANGE };
enum nm_pkg_may nm_pkg_may(void);

/* 0, or -1. */
int nm_pkg_open(struct nm_pkg *p, uint64_t va);
void nm_pkg_close(struct nm_pkg *p);

/* All below give NM_PKG_OK, a refusal of the server, or -1 when it does not
 * answer. */

/* A call with one string in its page, or without a page (`query` NULL).
 * `out` (may be NULL): the two words of the reply. */
int64_t nm_pkg_call(struct nm_pkg *p, uint64_t op, uint64_t a, uint64_t b, const char *query, uint64_t out[2]);

/* The whole text a question is answered with, or JOB_TEXT for the job `a`.
 * *text is from malloc and ends with a NUL; NULL when there is none. */
int64_t nm_pkg_text(struct nm_pkg *p, uint64_t op, uint64_t a, const char *query, char **text);

/* Hands over the sender of this program's file sessions, once: files the
 * program has opened (a handle of nm_fs_open) are read by the server then. The
 * sessions that are open go on, and no other can be opened. */
int64_t nm_pkg_attach_fs(struct nm_pkg *p);

/* One change: the archives behind `files` (handles) go in, `names` go out.
 * *job is the number of its job. */
int64_t nm_pkg_change(struct nm_pkg *p, const uint64_t *files, size_t file_count, const char *const *names,
                      size_t name_count, uint64_t *job);

/* The downloaded index behind the handle `file`, from `url`, of the repository
 * with the key `key` (hexadecimal). */
int64_t nm_pkg_set_source(struct nm_pkg *p, uint64_t file, const char *url, const char *key, uint64_t *job);

int64_t nm_pkg_job(struct nm_pkg *p, uint64_t job, struct nm_pkg_job_info *info);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_PKG_H */
