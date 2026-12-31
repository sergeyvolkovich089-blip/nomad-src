#ifndef _NOMAD_POSIX_PWD_H
#define _NOMAD_POSIX_PWD_H
#include <sys/types.h>
/* One record: the session's own user (USER/HOME from the environment;
 * nomad has no password database to read). */
struct passwd {
    char *pw_name;
    char *pw_passwd;
    uid_t pw_uid;
    gid_t pw_gid;
    char *pw_gecos;
    char *pw_dir;
    char *pw_shell;
};
struct passwd *getpwuid(uid_t uid);
struct passwd *getpwnam(const char *name);
int getpwuid_r(uid_t uid, struct passwd *entry, char *text, size_t size, struct passwd **found);
int getpwnam_r(const char *name, struct passwd *entry, char *text, size_t size, struct passwd **found);
#endif
