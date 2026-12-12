#ifndef _NOMAD_POSIX_GRP_H
#define _NOMAD_POSIX_GRP_H
#include <sys/types.h>
/* nomad has no groups: every lookup misses. */
struct group {
    char *gr_name;
    char *gr_passwd;
    gid_t gr_gid;
    char **gr_mem;
};
static inline struct group *getgrgid(gid_t gid) {
    (void)gid;
    return (struct group *)0;
}
static inline struct group *getgrnam(const char *name) {
    (void)name;
    return (struct group *)0;
}
#endif
